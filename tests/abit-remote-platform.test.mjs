import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {gzipSync} from 'node:zlib';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import path from 'node:path';
import os from 'node:os';
import {createRemotePlatform,adOptionsFromEnvironment} from '../src/abit-remote-platform.mjs';
import {createConsoleProxy} from '../src/abit-console-proxy.mjs';
import {WINDOWS_NODE_ARCHIVE} from '../src/abit-device-pairing-release.mjs';
import {WebSocket,WebSocketServer} from 'ws';

async function reservePort(){
  const server=http.createServer();await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const port=server.address().port;await new Promise(resolve=>server.close(resolve));return port;
}
async function fixture(options={}){
  const port=await reservePort(),publicUrl='http://127.0.0.1:'+port;
  const runtime=mkdtempSync(path.join(os.tmpdir(),'abit-platform-'));
  if(options.attendedClientFixture)writeFileSync(path.join(runtime,'ABiT.Remote.Client.exe'),options.attendedClientFixture,{mode:0o600});
  const principals={
    alice:{userId:'user/console/alice',displayName:'Alice',email:'alice@example.test',meshCookie:'private-alice-cookie'},
    bob:{userId:'user/console/bob',displayName:'Bob',email:'bob@example.test',meshCookie:'private-bob-cookie'}
  };
  const observedIps=[];
  const auth={
    install(){},
    authenticateDashboard:req=>{observedIps.push(req.ip);return principals[req.headers['x-test-account']]||null;},
    authenticateBearer:req=>principals[String(req.headers.authorization||'').replace('Bearer ','')]||null,
    dashboardCsrf:()=> 'fixture-csrf',
    requireDashboardCsrf(req){if(req.headers['x-csrf-token']!=='fixture-csrf'||req.headers.origin!==publicUrl)throw Object.assign(new Error('Bad CSRF'),{code:'CSRF_INVALID',status:403});},
    close(){}
  };
  if(options.requireWorkIdentity)auth.requireWorkIdentity=options.requireWorkIdentity;
  const meshFactory=ctx=>({
    async connect(){return {_id:ctx.userId};},
    async listDevices(){if(options.devicesFor)return options.devicesFor(ctx.userId);return ctx.userId.endsWith('/alice')?[{_id:'node/console/one',name:'Test device',meshid:'mesh/console/qa',osdesc:'Windows 2022',conn:1,agent:{id:4}}]:[];},
    async listGroups(){return [{_id:'mesh/console/qa',name:'QA',mtype:2,privateField:'should-not-export'}];},
    async listFiles(){return {path:'C:\\fixture',dir:[{n:'example.txt',t:3,s:4}]};},
    async readFile(){return Buffer.from('hello');},
    close(){}
  });
  const devicePairingRelease=options.nodeArchiveFixture===undefined?options.devicePairingRelease:{
    verified:true,publicUrl,databasePath:path.join(runtime,'auth.sqlite'),nodeArchiveBytes:options.nodeArchiveFixture
  };
  if(options.nodeArchiveFixture!==undefined)auth.devicePairing={};
  if(options.activityFixture){
    const {DatabaseSync}=await import("node:sqlite");
    const {prepareDevicePairingRegistry}=await import("../src/abit-device-pairing.mjs");
    const db=new DatabaseSync(path.join(runtime,"auth.sqlite"));
    prepareDevicePairingRegistry(db);db.close();auth.devicePairing={};
  }
  const platform=createRemotePlatform({...options,devicePairingRelease,publicUrl,runtimeDirectory:runtime,auth,meshFactory,pollIntervalMs:10});
  await new Promise(resolve=>platform.server.listen(port,'127.0.0.1',resolve));
  return {platform,publicUrl,runtime,principals,observedIps,async close(){await platform.close();rmSync(runtime,{recursive:true,force:true});}};
}
async function rpc(f,who,name,args={}){
  const response=await fetch(f.publicUrl+'/mcp',{method:'POST',headers:{Authorization:'Bearer '+who,'Content-Type':'application/json',Accept:'application/json, text/event-stream'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}})});
  const body=await response.json();return {response,body,result:body.result?.content?.[0]?.text?JSON.parse(body.result.content[0].text):null};
}
test('HTTP MCP requires an account, advertises discovery, and executes tools with that account',async()=>{
  const f=await fixture();try{
    const unauthorized=await fetch(f.publicUrl+'/mcp',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
    assert.equal(unauthorized.status,401);assert.match(unauthorized.headers.get('www-authenticate'),/oauth-protected-resource\/mcp/);
    const identity=await rpc(f,'alice','who_am_i');assert.equal(identity.response.status,200);assert.equal(identity.result.userId,f.principals.alice.userId);assert.equal(identity.result.meshCookie,undefined);
    const initialize=await fetch(f.publicUrl+'/mcp',{method:'POST',headers:{Authorization:'Bearer alice','Content-Type':'application/json',Accept:'application/json, text/event-stream'},body:JSON.stringify({jsonrpc:'2.0',id:2,method:'initialize',params:{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'branding-check',version:'1'}}})}).then(r=>r.json());
    assert.equal(initialize.result.serverInfo.title,'ABiT Remote');
    assert.equal(initialize.result.serverInfo.icons[0].src,f.publicUrl+'/assets/ar-logo.png');
    const logo=await fetch(initialize.result.serverInfo.icons[0].src,{headers:{Origin:'https://chatgpt.com'}});
    assert.equal(logo.status,200);assert.match(logo.headers.get('content-type'),/^image\/png/);
    assert.equal(logo.headers.get('access-control-allow-origin'),'*');
    const logoBytes=Buffer.from(await logo.arrayBuffer());
    assert.equal(logoBytes.subarray(0,8).toString('hex'),'89504e470d0a1a0a');
    assert.equal(logoBytes.length,1534026);
    const assetWrite=await fetch(f.publicUrl+'/assets/ar-logo.png',{method:'POST',headers:{Origin:'https://chatgpt.com'}});
    assert.equal(assetWrite.status,403,'Public image exception is GET/HEAD only');
    const devices=await rpc(f,'alice','list_devices');assert.equal(devices.result.length,1);
    const other=await rpc(f,'bob','list_devices');assert.deepEqual(other.result,[]);
    const groups=await rpc(f,'alice','list_device_groups');assert.equal(groups.result[0].privateField,undefined);
  }finally{await f.close();}
});
test('MCP device actions deny another account and dashboard mutations require CSRF',async()=>{
  const f=await fixture();try{
    const denied=await rpc(f,'bob','read_text_file',{device_id:'node/console/one',path:'C:\\fixture\\example.txt'});assert.equal(denied.body.result.isError,true);assert.equal(denied.result.error.code,'DEVICE_DENIED');
    const read=await rpc(f,'alice','read_text_file',{device_id:'node/console/one',path:'C:\\fixture\\example.txt'});assert.equal(read.result.content,'hello');assert.equal(read.result.bytes,5);
    const noCsrf=await fetch(f.publicUrl+'/api/jobs',{method:'POST',headers:{'x-test-account':'alice','Content-Type':'application/json'},body:'{}'});assert.equal(noCsrf.status,403);
    const foreign=await fetch(f.publicUrl+'/api/me',{headers:{'x-test-account':'alice',Origin:'https://evil.example'}});assert.equal(foreign.status,403);
    const me=await fetch(f.publicUrl+'/api/me',{headers:{'x-test-account':'alice'}}).then(r=>r.json());assert.equal(me.csrf,'fixture-csrf');assert.equal(me.meshCookie,undefined);
  }finally{await f.close();}
});
test('device labels stay account-scoped, resolve exactly and never replace device IDs',async()=>{
  const target={_id:'node/console/one',name:'ORIGINAL-ONE',meshid:'mesh/console/qa',osdesc:'Windows',conn:1,host:'not-for-export.example.test'};
  const second={...target,_id:'node/console/two',name:'ORIGINAL-TWO'};
  let aliceDevices=[target,second];
  const f=await fixture({devicesFor:user=>user.endsWith('/alice')?aliceDevices:[target]});
  try{
    const alias='qa.example.test:3389';
    const update={device_id:target._id,display_name:'QA receiving',endpoint_alias:'QA.Example.Test:3389'};
    const put=(account,body,csrf='fixture-csrf')=>fetch(f.publicUrl+'/api/devices/label',{method:'PUT',headers:{'x-test-account':account,'x-csrf-token':csrf,Origin:f.publicUrl,'Content-Type':'application/json'},body:JSON.stringify(body)});
    assert.equal((await put('alice',update,'invalid')).status,403);
    assert.equal((await put('bob',{...update,device_id:second._id})).status,403);
    assert.equal((await put('alice',{...update,endpoint_alias:'https://qa.example.test:3389'})).status,400);
    assert.equal((await put('alice',{...update,endpoint_alias:'qa.example.test:65536'})).status,400);
    assert.equal((await put('alice',{...update,ownerId:'user/console/bob'})).status,400);
    const saved=await put('alice',update);
    assert.equal(saved.status,200);
    assert.equal((await saved.json()).endpointAlias,alias);
    for(const reference of [alias.toUpperCase(),'qa receiving','original-one']){
      const r=await rpc(f,'alice','resolve_device',{reference});
      assert.equal(r.result.deviceId,target._id);
      assert.equal(r.result.agentName,target.name);
      assert.equal(r.result.host,undefined);
    }
    const find = (who,reference)=>rpc(f,who,'resolve_device',{reference});
    assert.equal((await find('alice','qa.example.test')).result.error.code,'DEVICE_REFERENCE_NOT_FOUND');
    assert.equal((await find('alice','3389')).result.error.code,'INVALID_ARGUMENT');
    const references=['Intermarket QA','APP.example.test','192.0.2.10','192.0.2.10:3389','2001:0db8::ac','[2001:0db8::ac]:443','intermarket QA'];
    const expanded=await put('alice',{...update,lookup_references:references});
    assert.equal(expanded.status,200);
    assert.deepEqual((await expanded.json()).lookupReferences,
      ['intermarket qa','app.example.test','192.0.2.10','192.0.2.10:3389','2001:db8::ac','[2001:db8::ac]:443']);
    for(const reference of references) assert.equal((await find('alice',reference)).result.deviceId,target._id,reference);
    assert.equal((await find('alice','192.0.2.10:443')).result.error.code,'DEVICE_REFERENCE_NOT_FOUND');
    assert.equal((await find('alice','example.test')).result.error.code,'DEVICE_REFERENCE_NOT_FOUND');
    assert.equal((await find('bob','intermarket qa')).result.error.code,'DEVICE_REFERENCE_NOT_FOUND');
    assert.equal((await put('alice',{...update,lookup_references:['192.999.0.1']})).status,400);
    assert.equal((await put('alice',{...update,lookup_references:Array(17).fill('fixture')})).status,400);
    assert.equal((await put('alice',{...update,display_name:'Receiving QA'})).status,200,
      'a client using the old endpoint-only shape can still update without erasing extra references');
    assert.equal((await find('alice','app.example.test')).result.deviceId,target._id);
    assert.equal((await find('bob',alias)).result.error.code,'DEVICE_REFERENCE_NOT_FOUND');
    assert.equal((await find('bob','original-one')).result.name,target.name);
    assert.equal((await rpc(f,'alice','read_text_file',{device_id:alias,path:'C:\\example.txt'})).result.error.code,'INVALID_DEVICE');
    const sealed=f.platform.jobs.db.prepare('SELECT metadata FROM remote_device_labels WHERE owner_id=? AND device_id=?').get(f.principals.alice.userId,target._id).metadata;
    assert.ok(!sealed.includes(alias)&&!sealed.includes(update.display_name));
    assert.equal((await put('alice',{...update,device_id:second._id,lookup_references:['192.0.2.10']})).status,200);
    assert.equal((await find('alice',alias)).result.error.code,'DEVICE_REFERENCE_AMBIGUOUS');
    assert.equal((await find('alice','192.0.2.10')).result.error.code,'DEVICE_REFERENCE_AMBIGUOUS');
    assert.equal((await put('alice',{device_id:second._id,display_name:'',endpoint_alias:'',lookup_references:[]})).status,200);
    assert.equal((await find('alice',alias)).result.deviceId,target._id);
    aliceDevices=[second];
    assert.equal((await find('alice',alias)).result.error.code,'DEVICE_REFERENCE_NOT_FOUND');
    assert.equal((await put('alice',update)).status,403);
  }finally{await f.close();}
});
test('job output is owner scoped and rechecks current device permission',async()=>{
  const f=await fixture();try{
    const created=f.platform.jobs.create({ownerId:f.principals.alice.userId,deviceId:'node/console/one',requestId:'ownership-1',kind:'shell',parameters:{command:'fixture'}});
    f.platform.jobs.transition(f.principals.alice.userId,created.job.jobId,'running');
    f.platform.jobs.transition(f.principals.alice.userId,created.job.jobId,'completed',{output:'private result',exitCode:0});
    const own=await rpc(f,'alice','get_job',{job_id:created.job.jobId});assert.equal(own.result.result.output,'private result');
    const other=await rpc(f,'bob','get_job',{job_id:created.job.jobId});assert.equal(other.body.result.isError,true);assert.equal(other.result.error.code,'NOT_FOUND');
    const unauthorizedJob=f.platform.jobs.create({ownerId:f.principals.alice.userId,deviceId:'node/console/revoked',requestId:'revoked-1',kind:'shell',parameters:{command:'fixture'}});
    const revoked=await rpc(f,'alice','get_job',{job_id:unauthorizedJob.job.jobId});assert.equal(revoked.result.error.code,'DEVICE_DENIED');
  }finally{await f.close();}
});
test('single runtime prevents a second process instance from mutating active job state',async()=>{
  const f=await fixture();try{
    assert.throws(()=>createRemotePlatform({runtimeDirectory:f.runtime,publicUrl:f.publicUrl}),/owns this private runtime/);
  }finally{await f.close();}
});

test('console proxy injects only the signed-in user cookie for HTTP and WebSocket and refuses cross-origin upgrades',async()=>{
  let seenHttp,seenWs;
  const upstream=http.createServer((req,res)=>{seenHttp=req.headers;res.setHeader('Set-Cookie','private-upstream=hidden');res.setHeader('Content-Type','application/json');res.end('{"ok":true}');});
  const upstreamWs=new WebSocketServer({server:upstream});
  upstreamWs.on('connection',(socket,req)=>{seenWs=req.headers;socket.on('message',data=>socket.send(data));});
  await new Promise(resolve=>upstream.listen(0,'127.0.0.1',resolve));
  const proxyPort=await reservePort(),publicUrl='http://127.0.0.1:'+proxyPort;
  const proxy=createConsoleProxy({publicUrl,meshBaseUrl:'http://127.0.0.1:'+upstream.address().port+'/console/',authenticate:req=>req.headers['x-test-account']==='alice'?{meshCookie:'alice-native-session'}:null});
  const server=http.createServer((req,res)=>proxy.middleware(req,res,()=>{res.statusCode=404;res.end();}));
  server.on('upgrade',async(req,socket,head)=>{if(!await proxy.upgrade(req,socket,head))socket.destroy();});
  await new Promise(resolve=>server.listen(proxyPort,'127.0.0.1',resolve));
  try{
    const clientIdentity={"cf-connecting-ip":"198.51.100.30","cf-connecting-ipv6":"2001:db8::30","cf-pseudo-ipv4":"198.51.100.30","cf-visitor":"198.51.100.30","true-client-ip":"198.51.100.30","x-real-ip":"198.51.100.30","x-client-ip":"198.51.100.30","x-cluster-client-ip":"198.51.100.30","fastly-client-ip":"198.51.100.30","x-envoy-external-address":"198.51.100.30","x-forwarded-client-cert":"untrusted"};
    const response=await fetch(publicUrl+'/console/test',{headers:{...clientIdentity,'x-test-account':'alice',Cookie:'browser-credential=wrong',Authorization:'Bearer wrong'}});
    assert.equal(response.status,200);assert.equal(response.headers.get('set-cookie'),null);
    assert.equal(seenHttp.cookie,'alice-native-session');assert.equal(seenHttp.authorization,undefined);assert.equal(seenHttp['x-meshauth'],undefined);
    for(const key of Object.keys(clientIdentity))assert.equal(seenHttp[key],undefined,key);
    const socket=new WebSocket(publicUrl.replace('http','ws')+'/console/control.ashx',{headers:{...clientIdentity,'x-test-account':'alice',Origin:publicUrl,Cookie:'wrong'}});
    await new Promise((resolve,reject)=>{socket.once('open',resolve);socket.once('error',reject);});
    const echoed=new Promise(resolve=>socket.once('message',data=>resolve(String(data))));
    socket.send('hello');assert.equal(await echoed,'hello');assert.equal(seenWs.cookie,'alice-native-session');
    for(const key of Object.keys(clientIdentity))assert.equal(seenWs[key],undefined,key);
    socket.terminate();
    const refused=new WebSocket(publicUrl.replace('http','ws')+'/console/control.ashx',{headers:{'x-test-account':'alice',Origin:'https://evil.example'}});
    const status=await new Promise((resolve,reject)=>{refused.once('unexpected-response',(_req,res)=>{resolve(res.statusCode);res.resume();refused.terminate();});refused.on('error',()=>{});refused.once('open',()=>reject(new Error('Unexpected cross-origin connection')));});
    assert.equal(status,403);
  }finally{
    proxy.close();for(const client of upstreamWs.clients)client.terminate();upstreamWs.close();
    server.closeAllConnections();upstream.closeAllConnections();
    await Promise.all([new Promise(resolve=>server.close(resolve)),new Promise(resolve=>upstream.close(resolve))]);
  }
});
test('console transport refuses plaintext remote hosts',()=>{
  assert.throws(()=>createConsoleProxy({publicUrl:'https://mcp.example.test',meshBaseUrl:'http://remote.example.test/console/',authenticate:()=>null}),/verified TLS/);
});

test('API and MCP authenticate before body parsing and reject compressed authenticated bodies',async()=>{
  const f=await fixture();try{
    for(const endpoint of ['/api/jobs','/mcp']){
      const denied=await fetch(f.publicUrl+endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:'{invalid'});
      assert.equal(denied.status,401,endpoint+' must reject identity before parsing');
    }
    const headers={'Content-Type':'application/json','Content-Encoding':'gzip',Authorization:'Bearer alice',Accept:'application/json, text/event-stream'};
    const rejected=await fetch(f.publicUrl+'/mcp',{method:'POST',headers,body:gzipSync('{}')});
    assert.equal(rejected.status,415);
    const api=await fetch(f.publicUrl+'/api/jobs',{method:'POST',headers:{...headers,'x-test-account':'alice','x-csrf-token':'fixture-csrf',Origin:f.publicUrl},body:gzipSync('{}')});
    assert.equal(api.status,415);
  }finally{await f.close();}
});
test('forwarded client IP is ignored by default and bounded to explicit loopback proxy trust',async()=>{
  const plain=await fixture();try{
    await fetch(plain.publicUrl+'/api/me',{headers:{'x-test-account':'alice','X-Forwarded-For':'203.0.113.7'}});
    assert.equal(plain.observedIps.at(-1),'127.0.0.1');
  }finally{await plain.close();}
  const proxy=await fixture({trustLoopbackProxy:true});try{
    await fetch(proxy.publicUrl+'/api/me',{headers:{'x-test-account':'alice','X-Forwarded-For':'203.0.113.7, 198.51.100.9'}});
    assert.equal(proxy.observedIps.at(-1),'198.51.100.9','untrusted earlier forwarding hop cannot select the rate-limit key');
    await fetch(proxy.publicUrl+'/api/me',{headers:{'x-test-account':'alice','X-Forwarded-For':'198.51.100.10'}});
    assert.equal(proxy.observedIps.at(-1),'198.51.100.10','distinct proxy-attested clients keep independent IP keys');
  }finally{await proxy.close();}
});

test('server setup stays unavailable until a verified pairing release is enabled',async()=>{
  const f=await fixture();try{
    const page=await fetch(f.publicUrl+'/connect');
    assert.equal(page.status,200);
    assert.equal(page.headers.get('referrer-policy'),'same-origin');
    const html=await page.text();
    assert.match(html,/Device setup has not been enabled/);
    assert.doesNotMatch(html,/id="installCommand"/);
    for(const route of ['/install/windows.ps1','/install/windows-bootstrap.ps1','/install/linux.sh']){
      const result=await fetch(f.publicUrl+route);
      assert.equal(result.status,404);
      assert.equal((await result.json()).error.code,'DEVICE_PAIRING_UNAVAILABLE');
    }
    const signed=await fetch(f.publicUrl+'/connect',{headers:{'x-test-account':'alice'}}).then(response=>response.text());
    assert.match(signed,/alice@example\.test/);
    assert.doesNotMatch(signed,/private-alice-cookie/);
  }finally{await f.close();}
});


test('real platform defaults to persistent OAuth authorization and supports explicit bounded policy', async t => {
  const { createHash, randomBytes } = await import('node:crypto');
  const { DatabaseSync } = await import('node:sqlite');
  for (const [label, policy, persistent] of [
    ['persistent default', undefined, true], ['explicit bounded policy', false, false]
  ]) await t.test(label, async () => {
    const port = await reservePort(), publicUrl = 'http://127.0.0.1:' + port;
    const runtime = mkdtempSync(path.join(os.tmpdir(), 'abit-platform-auth-'));
    const settings = {
      publicUrl, runtimeDirectory: runtime, persistentAuthorization: policy,
      loginMesh: async ({ username, password }) => {
        assert.equal(username, 'alice');
        assert.equal(password, 'synthetic-platform-password');
        return { cookie: 'synthetic-platform-cookie', identity: { _id: 'user//alice', name: 'Alice', email: 'alice@example.invalid' } };
      }
    };
    let platform;
    try {
      platform = createRemotePlatform(settings);
      await new Promise(resolve => platform.server.listen(port, '127.0.0.1', resolve));
      const jar = new Map(), resource = publicUrl + '/mcp';
      const field = (text, name) => {
        const match = text.match(new RegExp('name="' + name + '" value="([^"]+)"'));
        assert.ok(match, 'Expected form field ' + name);
        return match[1];
      };
      const call = async (target, { form, json } = {}) => {
        const headers = {};
        if (jar.size) headers.Cookie = [...jar].map(([key, value]) => key + '=' + value).join('; ');
        if (form || json) headers.Origin = publicUrl;
        if (form) headers['Content-Type'] = 'application/x-www-form-urlencoded';
        if (json) headers['Content-Type'] = 'application/json';
        const response = await fetch(publicUrl + target, {
          method: form || json ? 'POST' : 'GET', headers, redirect: 'manual',
          body: form ? new URLSearchParams(form) : json ? JSON.stringify(json) : undefined
        });
        for (const header of response.headers.getSetCookie()) {
          const first = header.split(';')[0], split = first.indexOf('=');
          jar.set(first.slice(0, split), first.slice(split + 1));
        }
        const text = await response.text();
        return { status: response.status, location: response.headers.get('location'), text,
          data: response.headers.get('content-type')?.includes('application/json') ? JSON.parse(text) : undefined };
      };
      const registered = await call('/register', { json: {
        client_name: 'Platform auth test', redirect_uris: ['http://127.0.0.1:48999/callback'],
        token_endpoint_auth_method: 'none'
      } });
      assert.equal(registered.status, 201, registered.text);
      const client = registered.data, login = await call('/login');
      const signedIn = await call('/login', { form: {
        csrf: field(login.text, 'csrf'), username: 'alice', password: 'synthetic-platform-password'
      } });
      assert.equal(signedIn.status, 303, signedIn.text);
      const verifier = randomBytes(32).toString('base64url');
      const authorized = await call('/authorize?' + new URLSearchParams({
        client_id: client.client_id, redirect_uri: client.redirect_uris[0], response_type: 'code',
        code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256',
        scope: 'mcp:tools', resource
      }));
      assert.equal(authorized.status, 303, authorized.text);
      const consent = await call(authorized.location);
      assert.equal(consent.status, 200, consent.text);
      assert.equal(consent.text.includes('renews automatically until its access is revoked'), persistent);
      const allowed = await call('/consent', { form: {
        request: field(consent.text, 'request'), csrf: field(consent.text, 'csrf'), decision: 'allow'
      } });
      assert.equal(allowed.status, 303, allowed.text);
      const tokens = await call('/token', { form: {
        grant_type: 'authorization_code', client_id: client.client_id, code: new URL(allowed.location).searchParams.get('code'),
        redirect_uri: client.redirect_uris[0], code_verifier: verifier, resource
      } });
      assert.equal(tokens.status, 200, tokens.text);
      assert.equal(tokens.data.expires_in, 600);
      const database = new DatabaseSync(path.join(runtime, 'auth.sqlite'), { readOnly: true });
      try {
        const grant = database.prepare('SELECT expires_at FROM auth_grants').get();
        const refresh = database.prepare("SELECT expires_at FROM auth_tokens WHERE kind='refresh'").get();
        const access = database.prepare("SELECT expires_at FROM auth_tokens WHERE kind='access'").get();
        assert.equal(grant.expires_at === 0, persistent);
        assert.equal(refresh.expires_at === 0, persistent);
        assert.ok(access.expires_at > Date.now() / 1000);
      } finally { database.close(); }
      await platform.close();
      platform = createRemotePlatform(settings);
      const identity = await platform.auth.authenticateBearer({ headers: { authorization: 'Bearer ' + tokens.data.access_token } });
      assert.equal(identity.userId, 'user//alice');
      assert.ok(identity.expiresAt > Date.now() / 1000);
    } finally {
      await platform?.close();
      rmSync(runtime, { recursive: true, force: true });
    }
  });
});


test('public Node mirror serves only captured verified bytes at its exact versioned GET and HEAD path',async()=>{
  const bytes=Buffer.from('synthetic-verified-public-archive');
  const expected=Buffer.from(bytes);
  const f=await fixture({nodeArchiveFixture:bytes});
  try{
    bytes.fill(0);
    const get=await fetch(f.publicUrl+WINDOWS_NODE_ARCHIVE.route);
    assert.equal(get.status,200);assert.equal(get.headers.get('content-type'),'application/zip');
    assert.equal(Number(get.headers.get('content-length')),expected.length);
    assert.equal(get.headers.get('content-disposition'),'attachment; filename="'+WINDOWS_NODE_ARCHIVE.filename+'"');
    assert.deepEqual(Buffer.from(await get.arrayBuffer()),expected,'post-startup artifact mutation must not change served bytes');
    const head=await fetch(f.publicUrl+WINDOWS_NODE_ARCHIVE.route,{method:'HEAD'});
    assert.equal(head.status,200);assert.equal(Number(head.headers.get('content-length')),expected.length);
    assert.equal((await head.arrayBuffer()).byteLength,0);
    for(const target of [
      WINDOWS_NODE_ARCHIVE.route+'?url=https://another.invalid/archive.zip',
      WINDOWS_NODE_ARCHIVE.route+'/',
      '/install/node-v0.0.0-win-x64.zip','/install/auth.sqlite'
    ]){
      const result=await fetch(f.publicUrl+target);
      assert.equal(result.status,404,target);
    }
    assert.equal((await fetch(f.publicUrl+WINDOWS_NODE_ARCHIVE.route,{method:'POST'})).status,404);
  }finally{await f.close();}
  const missing=await fixture();
  try{assert.equal((await fetch(missing.publicUrl+WINDOWS_NODE_ARCHIVE.route)).status,404);}
  finally{await missing.close();}
});

const adEnvironmentFixture={
  ABIT_AD_ENABLED:'1',ABIT_AD_REALM:'COMPANY.EXAMPLE',ABIT_AD_UPN_SUFFIX:'company.example',
  ABIT_AD_DC_HOSTNAME:'dc.company.example',ABIT_AD_SEARCH_BASE:'DC=company,DC=example',
  ABIT_AD_DOMAIN_SID:'S-1-5-21-1-2-3',ABIT_AD_NETBIOS_DOMAIN:'COMPANY',
  ABIT_AD_REQUIRED_GROUP_SIDS:'S-1-5-21-1-2-3-513'
};
test('AD startup configuration fails closed for partial or ambiguous provider flags',()=>{
  assert.deepEqual(adOptionsFromEnvironment({}),{ad:undefined,adGoogleMigration:false});
  const enabled=adOptionsFromEnvironment(adEnvironmentFixture);
  assert.equal(enabled.ad.realm,'COMPANY.EXAMPLE');
  assert.deepEqual(enabled.ad.requiredGroupSids,['S-1-5-21-1-2-3-513']);
  assert.equal(enabled.adGoogleMigration,false);
  assert.equal(adOptionsFromEnvironment({...adEnvironmentFixture,ABIT_AD_GOOGLE_MIGRATION:'1'}).adGoogleMigration,true);
  assert.equal(adOptionsFromEnvironment({...adEnvironmentFixture,ABIT_AD_GOOGLE_MIGRATION:'0'}).adGoogleMigration,false);
  for(const flag of ['', 'true', 'yes', '0', undefined]){
    assert.throws(()=>adOptionsFromEnvironment({...adEnvironmentFixture,ABIT_AD_ENABLED:flag}),/ABIT_AD_ENABLED/);
  }
  assert.throws(()=>adOptionsFromEnvironment({ABIT_AD_REALM:'COMPANY.EXAMPLE'}),/ABIT_AD_ENABLED/);
  assert.throws(()=>adOptionsFromEnvironment({...adEnvironmentFixture,ABIT_AD_GOOGLE_MIGRATION:'true'}),/ABIT_AD_GOOGLE_MIGRATION/);
  assert.throws(()=>adOptionsFromEnvironment({...adEnvironmentFixture,ABIT_AD_REQUIRED_GROUP_SIDS:''}),/configuration is invalid/);
  assert.throws(()=>adOptionsFromEnvironment({...adEnvironmentFixture,ABIT_AD_DC_HOSTNAME:'outside.example'}),/configuration is invalid/);
});
test('gateway passes the reviewed AD policy to its actual sign-in page and exposes Google only in explicit migration',async()=>{
  const ad=adOptionsFromEnvironment(adEnvironmentFixture).ad;
  for(const migration of [false,true]){
    const port=await reservePort(),publicUrl='http://127.0.0.1:'+port;
    const runtime=mkdtempSync(path.join(os.tmpdir(),'abit-ad-platform-'));
    let platform;
    try{
      platform=createRemotePlatform({publicUrl,runtimeDirectory:runtime,ad,adGoogleMigration:migration,
        googleClientId:migration?'1234567890-platform-fixture.apps.googleusercontent.com':undefined});
      await new Promise(resolve=>platform.server.listen(port,'127.0.0.1',resolve));
      const response=await fetch(publicUrl+'/login');
      assert.equal(response.status,200);
      const html=await response.text();
      assert.match(html,/Use your own ABiT Windows Active Directory account/);
      assert.match(html,/Windows account password/);
      assert.match(html,/src="\/assets\/ar-logo\.png"/);
      assert.equal(html.includes('action="/login/google"'),migration);
      assert.doesNotMatch(html,/Continue with Microsoft|Sign in with an administrator account/);
      const loginForms=[...html.matchAll(/<form\b[^>]*action="\/login"[^>]*>[\s\S]*?<\/form>/g)].map(match=>match[0]);
      const recoveryForms=loginForms.filter(form=>form.includes('name="mode" value="local-recovery"'));
      const companyForms=loginForms.filter(form=>!recoveryForms.includes(form));
      assert.equal(companyForms.length,1,'Exactly one company-account password form');
      assert.doesNotMatch(companyForms[0],/name="token"|name="mode"/,'Company users do not enter a local authenticator code');
      assert.equal(recoveryForms.length,migration?1:0,'Local recovery exists only during explicit migration');
      assert.equal(loginForms.length,migration?2:1,'No additional local password form');
      if(migration){
        assert.match(recoveryForms[0],/name="username" value="imran"/);
        assert.match(recoveryForms[0],/name="token"/,'Existing administrator MFA is preserved');
      }else assert.doesNotMatch(html,/Administrator recovery|name="token"/);
      const csrf=companyForms[0].match(/name="csrf" value="([^"]+)"/)?.[1];
      assert.ok(csrf);
      const cookie=response.headers.getSetCookie().map(value=>value.split(';',1)[0]).join('; ');
      const injected=await fetch(publicUrl+'/login',{method:'POST',redirect:'manual',headers:{
        Origin:publicUrl,Cookie:cookie,'Content-Type':'application/x-www-form-urlencoded'
      },body:new URLSearchParams({csrf,username:'operator@company.example',password:'fixture-password-never-sent-upstream',token:'123456'})});
      assert.equal(injected.status,400,'A company form cannot inject the local MFA path');
      assert.match(await injected.text(),/Enter your full company account/);
    }finally{if(platform)await platform.close();rmSync(runtime,{recursive:true,force:true});}
  }
});

test('staff signs in directly from the existing gateway login without changing the AD flow',async()=>{
  const ad=adOptionsFromEnvironment(adEnvironmentFixture).ad;
  const port=await reservePort(),publicUrl='https://remote.example.test',base='http://127.0.0.1:'+port;
  const runtime=mkdtempSync(path.join(os.tmpdir(),'abit-staff-login-'));
  let platform;
  try{
    platform=createRemotePlatform({publicUrl,internalHosts:['127.0.0.1:'+port],runtimeDirectory:runtime,ad,companyInventory:true,enableAttendedSupport:true,attendedOperators:['user/console/native'],
      staffOAuth:{provider:{begin(){return 'https://erp.abit.ai/login';},async revoke(){},async passwordLogin(user,pwd){
        if(pwd!=='fixture-success')throw Error('invalid');
        return {proof:{user,expiresAt:Date.now()+60000,attended:user==='staff@example.test'},tokens:{sid:'fixture'}};
      }}}});
    await new Promise(resolve=>platform.server.listen(port,'127.0.0.1',resolve));
    const req=(route,opts={})=>fetch(base+route,{...opts,headers:{Host:'remote.example.test',...(opts.headers||{})}});
    const loginPage=await req('/login');
    assert.ok(!loginPage.headers.get('content-security-policy').includes('https://erp.abit.ai'));
    const html=await loginPage.text();
    assert.doesNotMatch(html,/staff\/login|Sign in with ERP staff account|Windows server access/);
    assert.equal((html.match(/<form /g)||[]).length,1);
    assert.match(html,/<form method="post" action="\/login">/);
    assert.match(html,/for="password">Password</);
    const nativePage=await req('/login?returnTo=%2Fconsole%2F');
    assert.ok(!nativePage.headers.get('content-security-policy').includes('https://erp.abit.ai'));
    const native=await nativePage.text();
    assert.doesNotMatch(native,/action="\/staff\/login"/);
    const old=await req('/staff/login',{redirect:'manual'});
    assert.equal(old.status,303);assert.equal(old.headers.get('location'),'/login');
    const start=await req('/staff/login',{method:'POST',headers:{Origin:publicUrl},redirect:'manual'});
    assert.equal(start.status,303);assert.equal(start.headers.get('location'),'https://erp.abit.ai/login');
    async function login(username,password,path='/login'){
      const form=await req(path),csrf=(await form.text()).match(/name="csrf" value="([^"]+)"/)[1];
      const Cookie=form.headers.getSetCookie().map(c=>c.split(';')[0]).join('; ');
      return req('/login',{method:'POST',redirect:'manual',headers:{Origin:publicUrl,Cookie},body:new URLSearchParams({csrf,username,password})});
    }
    assert.equal((await login('staff@example.test','wrong')).status,401);
    const operator=await login('  Staff@Example.Test  ','fixture-success');
    assert.equal(operator.status,303);assert.equal(operator.headers.get('location'),'/staff/workspace');
    const direct=await login('staff@example.test','fixture-success','/login?returnTo=%2Fattended');
    assert.equal(direct.headers.get('location'),'/staff/attended');
    const customer=await login('customer@example.test','fixture-success');
    assert.equal(customer.status,401);
    const Cookie=operator.headers.getSetCookie().find(c=>c.startsWith('__Secure-abit_staff_session=')).split(';')[0];
    const read=route=>req(route,{headers:{Cookie},redirect:'manual'});
    assert.equal((await req('/staff/workspace',{redirect:'manual'})).status,303);
    company.publish(runtime,[{deviceId:'node/console/'+'D'.repeat(64),name:'Team <PC>',online:true,secret:'never-expose'}]);
    const workspace=await read('/staff/workspace');
    assert.equal(workspace.status,200);assert.match(workspace.headers.get('cache-control'),/no-store/);
    const body=await workspace.text();
    assert.match(await (await read('/staff/workspace?view=jobs')).text(),/<h1>Jobs<\/h1>/);
    assert.match(await (await read('/staff/workspace?view=audit')).text(),/<h1>Audit<\/h1>/);
    assert.match(await (await read('/staff/workspace?view=unknown')).text(),/<h1>Devices<\/h1>/);
    assert.match(workspace.headers.get('content-security-policy'),/script-src 'self'/);
    assert.equal((await read('/assets/staff-ui.js')).status,200);
    assert.match(body,/id="addDeviceButton"/);
    assert.doesNotMatch(body,/id="addDialog"/);
    assert.match(await (await read('/login?returnTo=%2Fconnect')).text(),/Windows account password/);
    assert.match(body,/Company devices/);assert.match(body,/staff@example.test/);
    assert.match(body,/Team &lt;PC&gt;/);
    assert.doesNotMatch(body,/never-expose|node\/console|Run command|Open remote console/);
    assert.ok(body.includes('href="/staff/attended"'));
    assert.doesNotMatch(body,/\/assets\/app\.js|\/api\/devices|\/console\//);
    assert.equal((await read('/staff/attended')).status,200);
    assert.equal((await (await read('/staff/api/me')).json()).email,'staff@example.test');
    assert.equal((await read('/api/devices')).status,401);
    assert.equal((await req('/api/jobs',{method:'POST',headers:{Cookie}})).status,401);
  }finally{if(platform)await platform.close();rmSync(runtime,{recursive:true,force:true});}
});

test('directory status denial blocks every MCP tool and dashboard action before device work',async()=>{
  let admitted=true,work=0;
  const f=await fixture({requireWorkIdentity:async context=>{
    assert.equal(context.userId,'user/console/alice');
    if(!admitted)throw Object.assign(new Error('Company account is unavailable'),{code:'WORK_IDENTITY_DENIED',status:403});
    return {expiresAt:Math.floor(Date.now()/1000)+300};
  }});
  try{
    f.platform.service.listDevices=async()=>{work++;return[];};
    f.platform.service.submitShell=async()=>{work++;return{unexpected:true};};
    f.platform.service.resolveDevice=async()=>{work++;return{unexpected:true};};
    f.platform.service.setDeviceLabel=async()=>{work++;return{unexpected:true};};
    assert.equal((await rpc(f,'alice','list_devices')).body.result.isError,undefined);
    assert.equal(work,1);
    admitted=false;
    for(const [name,args] of [
      ['who_am_i',{}],['list_devices',{}],['resolve_device',{reference:'qa.example.test:3389'}],['list_jobs',{}],
      ['run_shell',{device_id:'node/console/one',request_id:'denied-operation-1',command:'hostname'}],
      ['browser_action',{device_id:'node/console/one',request_id:'denied-operation-2',client_id:'qa',environment_id:'fixture',action:'open',options:{url:'https://example.test'}}]
    ]){
      const denied=await rpc(f,'alice',name,args);
      assert.equal(denied.body.result.isError,true,name);
      assert.equal(denied.result.error.code,'WORK_IDENTITY_DENIED',name);
    }
    const api=await fetch(f.publicUrl+'/api/jobs',{method:'POST',headers:{'x-test-account':'alice','x-csrf-token':'fixture-csrf',Origin:f.publicUrl,'Content-Type':'application/json'},body:JSON.stringify({device_id:'node/console/one',request_id:'denied-operation-3',command:'hostname'})});
    assert.equal(api.status,403);
    const label=await fetch(f.publicUrl+'/api/devices/label',{method:'PUT',headers:{'x-test-account':'alice','x-csrf-token':'fixture-csrf',Origin:f.publicUrl,'Content-Type':'application/json'},body:JSON.stringify({device_id:'node/console/one',display_name:'Fixture',endpoint_alias:''})});
    assert.equal(label.status,403);
    assert.equal(work,1,'No denied operation may reach the device service');
  }finally{await f.close();}
});

test('private attended client download is opt-in, exact-account scoped and hash pinned',async()=>{
  const bytes=Buffer.from('MZ test fixture, not a client binary');
  const hash=createHash('sha256').update(bytes).digest('hex');
  const f=await fixture({enableAttendedSupport:true,attendedOperators:['user/console/alice'],attendedClientFixture:bytes,attendedClientSha256:hash});
  try{
    const get=(who)=>fetch(f.publicUrl+'/attended/download',{headers:who?{'x-test-account':who}:{}});
    assert.equal((await get()).status,401);
    assert.equal((await get('bob')).status,403);
    const res=await get('alice');assert.equal(res.status,200);
    assert.equal(res.headers.get('content-disposition'),'attachment; filename="ABiT.Remote.Client.exe"');
    assert.match(res.headers.get('cache-control'),/no-store/);
    assert.equal(res.headers.get('x-abit-sha256'),hash);
    assert.deepEqual(Buffer.from(await res.arrayBuffer()),bytes);
    const me=async(who)=>fetch(f.publicUrl+'/api/me',{headers:{'x-test-account':who}}).then(r=>r.json());
    assert.equal((await me('alice')).attendedDownload,true);
    assert.equal((await me('bob')).attendedDownload,false);
    const request=(who,csrf)=>fetch(f.publicUrl+'/api/attended/request',{method:'POST',headers:{'x-test-account':who,'Content-Type':'application/json','x-csrf-token':csrf,Origin:f.publicUrl},body:JSON.stringify({id:'123456789',control:true})});
    assert.equal((await request('alice','wrong')).status,403);
    assert.equal((await request('bob','fixture-csrf')).status,403);
    assert.equal((await request('alice','fixture-csrf')).status,404);
  }finally{await f.close();}
  const disabled=await fixture();
  try{assert.equal((await fetch(disabled.publicUrl+'/attended/download',{headers:{'x-test-account':'alice'}})).status,404);}
  finally{await disabled.close();}
});

import company from '../src/abit-company-inventory.cjs';
async function pairFixture(f,account,device,key){
  const {DatabaseSync}=await import('node:sqlite');
  const db=new DatabaseSync(path.join(f.runtime,'auth.sqlite'));
  try{
    db.prepare("INSERT INTO abit_device_admissions VALUES (?,?,?,?, 'accepted',1,1000,NULL)")
      .run(device.meshid,key,f.principals[account].userId,device._id);
  }finally{db.close();}
}
test('all accounts see shared devices, while actions require ownership even with overlapping native grants',async()=>{
  const ad=adOptionsFromEnvironment(adEnvironmentFixture).ad;
  const devices=['a','b','c'].map(key=>({_id:'node/console/'+key.repeat(64),
    meshid:'mesh/console/'+key.repeat(64),name:key,conn:key==='a'?1:0}));
  const f=await fixture({ad,companyInventory:true,activityFixture:true,requireWorkIdentity:async()=>null,devicesFor:()=>devices});
  try{
    const read=async name=>(await fetch(f.publicUrl+'/api/devices',{headers:{'x-test-account':name}})).json();
    for(const [i,account] of ['alice','bob'].entries()){
      Object.assign(f.principals[account],{userId:'user/console/~ad:'+ad.domainSid+'-'+(1101+i),email:account+'@'+ad.upnSuffix});
      await pairFixture(f,account,devices[i],account);
    }
    company.publish(f.runtime,devices.map(d=>({deviceId:d._id,name:d.name,online:!!d.conn})));
    for(const [i,account] of ['alice','bob'].entries()){
      const list=await read(account);
      assert.deepEqual(list.map(d=>d.deviceId).sort(),devices.map(d=>d._id).sort());
      assert.equal(list.filter(d=>d.inventoryOnly===true).length,2);
      assert.ok(list.filter(d=>d.inventoryOnly).every(d=>!d.capabilities.commands&&!d.capabilities.files));
      assert.equal(list[0].deviceId,devices[i]._id);
      assert.equal(list[0].online,i===0);
      const foreign=devices[1-i]._id;
      const denied=await rpc(f,account,'list_directory',{device_id:foreign,path:'/'});
      assert.equal(denied.body.result.isError,true);
      const change=await fetch(f.publicUrl+'/api/devices/label',{method:'PUT',
        headers:{'x-test-account':account,'x-csrf-token':'fixture-csrf',Origin:f.publicUrl,'Content-Type':'application/json'},
        body:JSON.stringify({device_id:foreign,display_name:'wrong account',endpoint_alias:''})});
      assert.equal(change.status,403);
    }
  }finally{await f.close();}
});
test('inventory excludes deleted, pending, unregistered pairing, revoked and foreign nodes',()=>{
  const meshid='mesh/console/'+'a'.repeat(64),_id='node/console/'+'b'.repeat(64);
  const node={domain:'console',_id,meshid,name:'Server',secret:'never'};
  const group={domain:'console',mtype:2,desc:'ABIT-PAIRING/v1:test'};
  const read=(a,n=node,g=group)=>company.project([n],{[meshid]:g},new Map(a?[[meshid,a]]:[]),()=>true);
  const accepted={node_id:_id,state:'accepted'};
  assert.deepEqual(read(accepted),[{name:'Server',deviceId:_id,online:true}]);
  for(const a of [null,{...accepted,state:'pending'},{...accepted,revoked_at:123},{...accepted,node_id:'other'}])assert.deepEqual(read(a),[]);
  assert.deepEqual(read(accepted,{...node,domain:'other'}),[]);
  assert.deepEqual(read(accepted,node,{...group,deleted:1}),[]);
  assert.equal(read(null,node,{...group,desc:''}).length,1);
});

test('central removal requires dashboard administrator, CSRF and exact confirmation, retaining audit',async()=>{
  const ad=adOptionsFromEnvironment(adEnvironmentFixture).ad;
  const id='node/console/'+'T'.repeat(64);
  const f=await fixture({ad,companyInventory:true,activityFixture:true,requireWorkIdentity:async()=>null,
    devicesFor:()=>[{_id:id,meshid:'mesh/console/'+'X'.repeat(64),name:'Fixture'}]});
  try{
    Object.assign(f.principals.alice,{userId:'user/console/~ad:S-1-5-21-2761477701-903393555-3608614079-37112',email:'jimran@abitcons.com',scope:'dashboard'});
    await pairFixture(f,'alice',{_id:id,meshid:'mesh/console/'+'X'.repeat(64)},'admin-owned');
    const read=async path=>(await fetch(f.publicUrl+'/api/'+path,{headers:{'x-test-account':'alice'}})).json();
    const remove=(account,confirmation='REMOVE TTTTTTTT',csrf='fixture-csrf')=>fetch(f.publicUrl+'/api/devices/remove',{method:'POST',
      headers:{'x-test-account':account,'x-csrf-token':csrf,Origin:f.publicUrl,'Content-Type':'application/json'},body:JSON.stringify({device_id:id,confirmation})});
    assert.equal((await read('me')).canRemove,true);
    assert.equal((await remove('bob')).status,403);
    assert.equal((await remove('alice',undefined,'wrong')).status,403);
    assert.equal((await remove('alice','wrong')).status,400);
    assert.equal((await read('devices')).length,1);
    assert.equal((await remove('alice')).status,200);
    assert.deepEqual(await read('devices'),[]);
    assert.equal((await read('audit'))[0].event,'device.removed');
  }finally{await f.close();}
});

test('native console recovers an interrupted initial handshake without replay or cross-session reconnect',async t=>{
  const {chromium}=await import('playwright');
  const {readFileSync}=await import('node:fs');
  const ws=new WebSocketServer({noServer:true});
  let attempts=0, failures=0;
  let script;
  const upstream=http.createServer((req,res)=>res.writeHead(200,{'Content-Type':'text/html','Content-Security-Policy':"connect-src 'self' wss://127.0.0.1:"+upstream.address().port+"; object-src 'none'"}).end('<script>var urlargs={}</script><script src="/console/scripts/'+script+'"></script>'));
  upstream.on('upgrade',(req,socket,head)=>{
    if(++attempts<=failures)return socket.destroy();
    ws.handleUpgrade(req,socket,head,peer=>peer.send(JSON.stringify({action:'serverinfo'})));
  });
  await new Promise(r=>upstream.listen(0,'127.0.0.1',r));
  t.after(()=>{for(const w of ws.clients)w.terminate();ws.close();upstream.close();});
  const f=await fixture({meshBaseUrl:'http://127.0.0.1:'+upstream.address().port+'/console/'});
  t.after(()=>f.close());
  f.principals.alice.sessionId='synthetic-1';
  f.principals.alice.scope='dashboard';
  const browser=await chromium.launch({headless:true});
  t.after(()=>browser.close());
  const endpoint=f.publicUrl+'/console/scripts/meshcentral-min.js';
  assert.equal((await fetch(endpoint,{redirect:'manual'})).status,303);
  const post=(sid,csrf='fixture-csrf')=>fetch(f.publicUrl+'/api/console/handshake',{method:'POST',
    headers:{'x-test-account':'alice','x-csrf-token':csrf,'x-abit-session':sid,Origin:f.publicUrl,'Content-Type':'application/json'},
    body:JSON.stringify({stage:'initial-close',attempt:0})});
  assert.equal((await post('another-session')).status,401);
  assert.equal((await post('synthetic-1','wrong')).status,403);
  for(const [name,fail,expected,baseline,change] of [
    ['meshcentral-min.js',1,1,true,false],['meshcentral-min.js',1,2,false,false],
    ['meshcentral.js',0,1,false,false],['meshcentral.js',3,4,false,false],['meshcentral-min.js',5,4,false,false],['meshcentral.js',1,1,false,true]
  ]){
    attempts=0;failures=fail;
    const page=await browser.newPage({extraHTTPHeaders:{'x-test-account':'alice'}});
    script=name;
    if(baseline)await page.route(endpoint,r=>r.fulfill({contentType:'text/javascript',body:readFileSync(new URL(import.meta.resolve('meshcentral/public/scripts/'+name)))}));
    const main=await page.goto(f.publicUrl+'/console/');
    assert.equal(main.headers()['content-security-policy'],"connect-src 'self' "+f.publicUrl.replace('http:','ws:')+"; object-src 'none'");
    if(change)page.on('response',r=>{if(r.url().endsWith('/api/console/handshake'))f.principals.alice.sessionId='synthetic-2';});
    const state=await page.evaluate(()=>{
      return new Promise(resolve=>{
        const client=MeshServerCreateControl('/console/');
        client.onStateChanged=(_,s)=>{if(s!==1)resolve(s);};
        client.Start();setTimeout(()=>resolve(-1),9000);
      });
    });
    await page.close();
    assert.equal(attempts,expected,name);
    assert.equal(state,fail<expected?2:0,name);
  }
});

test('console HTTPS checks identity and CSRF on every request and never replays a command',async t=>{
  const upstream=http.createServer(),ws=new WebSocketServer({server:upstream});
  const received=[];
  ws.on('connection',(peer,req)=>{
    assert.equal(req.url,'/console/control.ashx');
    assert.equal(req.headers.cookie,'private-alice-cookie');
    peer.on('message',data=>{received.push(data.toString());peer.send('ok');});
  });
  await new Promise(r=>upstream.listen(0,'127.0.0.1',r));
  t.after(()=>{for(const w of ws.clients)w.terminate();ws.close();upstream.close();});
  const f=await fixture({meshBaseUrl:'http://127.0.0.1:'+upstream.address().port+'/console/'});
  t.after(()=>f.close());
  for(const p of Object.values(f.principals))Object.assign(p,{sessionId:p.displayName,scope:'dashboard'});
  const post=(body,account='alice',csrf='fixture-csrf')=>fetch(f.publicUrl+'/api/console/control',{method:'POST',
    headers:{'x-test-account':account,'x-csrf-token':csrf,'x-abit-session':f.principals[account].sessionId,Origin:f.publicUrl,'Content-Type':'application/json'},
    body:JSON.stringify(body)});
  assert.equal((await post({op:'open'},'alice','bad')).status,403);
  const {id}=await (await post({op:'open'})).json();
  assert.ok(id);
  const send={id,op:'send',seq:0,frames:['{"action":"nodes"}']};
  for(const op of ['send','read','close'])assert.equal((await post({...send,op},'bob')).status,404);
  assert.equal((await post(send)).status,204);
  assert.equal((await post(send)).status,409);
  assert.deepEqual(await (await post({id,op:'read'})).json(),{frames:['ok']});
  assert.deepEqual(received,send.frames);
  f.principals.alice.sessionId='changed';
  assert.equal((await post({id,op:'read'})).status,404);
  f.principals.alice.sessionId='Alice';
  assert.equal((await post({id,op:'close'})).status,204);
  assert.equal((await post(send)).status,404);
});
