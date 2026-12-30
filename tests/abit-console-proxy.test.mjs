import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {WebSocket,WebSocketServer} from 'ws';
import {createConsoleProxy} from '../src/abit-console-proxy.mjs';

const deferred=()=>{let resolve;const promise=new Promise(r=>{resolve=r;});return {promise,resolve};};
async function bounded(promise,label,ms=5000){
  let timer;
  try{return await Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error(label+' timed out')),ms);})]);}
  finally{clearTimeout(timer);}
}
const closed=ws=>ws.readyState===WebSocket.CLOSED?Promise.resolve():new Promise(resolve=>ws.once('close',resolve));
async function until(check,label){const deadline=Date.now()+5000;while(!check()){if(Date.now()>=deadline)throw new Error(label+' timed out');await new Promise(r=>setTimeout(r,10));}return check();}
async function echo(ws,value){const reply=bounded(new Promise((resolve,reject)=>{ws.once('message',data=>resolve(data.toString()));ws.once('error',reject);}), 'echo');ws.send(value);assert.equal(await reply,value);}
async function fixture(t,{holdTags=new Set(),onAuthenticate}={}){
  const active=new Map([
    ['a',{sessionId:'browser-A',userId:'user/console/alice',meshCookie:'synthetic-mesh-A'}],
    ['b',{sessionId:'browser-B',userId:'user/console/bob',meshCookie:'synthetic-mesh-B'}],
    ['grant',{sessionId:'grant-A',userId:'user/console/alice',meshCookie:'synthetic-mesh-grant-A'}],
    ['unscoped',{userId:'user/console/private-helper',meshCookie:'synthetic-private-helper'}]
  ]);
  const upstream=http.createServer((req,res)=>res.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify({url:req.url,cookie:req.headers.cookie,authorization:req.headers.authorization,meshAuth:req.headers['x-meshauth']})));
  const server=http.createServer((req,res)=>{proxy.middleware(req,res,()=>res.writeHead(404).end()).catch(()=>res.writeHead(500).end());});
  const mesh=new WebSocketServer({noServer:true});
  const held=new Map(),remotes=new Map(),clients=new Set(),calls=new Map(),requests=new Map();
  function accept(req,socket,head){mesh.handleUpgrade(req,socket,head,ws=>mesh.emit('connection',ws,req));}
  mesh.on('connection',(ws,req)=>{
    const tag=new URL(req.url,'http://localhost').searchParams.get('tag');
    ws.on('error',()=>{});
    remotes.set(tag,ws);requests.set(tag,{url:req.url,cookie:req.headers.cookie});
    ws.on('message',(data,binary)=>{if(ws.readyState===WebSocket.OPEN)ws.send(data,{binary});});
  });
  upstream.on('upgrade',(req,socket,head)=>{
    socket.on('error',()=>{});
    const tag=new URL(req.url,'http://localhost').searchParams.get('tag');
    if(holdTags.has(tag)){const pending={req,socket,head,peerEnded:false};held.set(tag,pending);socket.once('end',()=>{pending.peerEnded=true;socket.end();});socket.resume();return;}
    accept(req,socket,head);
  });
  await new Promise(resolve=>upstream.listen(0,'127.0.0.1',resolve));
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const origin='http://127.0.0.1:'+server.address().port;
  const diagnostics=[];
  const proxy=createConsoleProxy({
    websocketDiagnostic:event=>diagnostics.push(event),
    publicUrl:origin,meshBaseUrl:'http://127.0.0.1:'+upstream.address().port+'/console/',
    authenticate:async req=>{
      const key=String(req.headers.cookie||'').replace(/^test-session=/,'');
      const principal=active.has(key)?structuredClone(active.get(key)):null;
      const count=(calls.get(key)||0)+1;calls.set(key,count);
      return onAuthenticate?onAuthenticate({key,principal,count,req}):principal;
    }
  });
  server.on('upgrade',(req,socket,head)=>{proxy.upgrade(req,socket,head).then(ok=>{if(!ok)socket.destroy();}).catch(()=>socket.destroy());});
  function raw(key,tag,query='' ){
    const ws=new WebSocket(origin.replace('http:','ws:')+'/console/control.ashx?tag='+encodeURIComponent(tag)+(query?'&'+query:''),{headers:{Origin:origin,Cookie:'test-session='+key}});
    clients.add(ws);ws.on('error',()=>{});ws.once('close',()=>clients.delete(ws));return ws;
  }
  async function open(key,tag,query){const ws=raw(key,tag,query);await bounded(new Promise((resolve,reject)=>{ws.once('open',resolve);ws.once('error',reject);}), 'open');return ws;}
  function release(tag){const item=held.get(tag);assert.ok(item,'held upstream upgrade exists');held.delete(tag);accept(item.req,item.socket,item.head);}
  t.after(async()=>{
    proxy.close();
    for(const ws of clients)ws.terminate();
    for(const ws of mesh.clients)ws.terminate();
    for(const item of held.values())item.socket.destroy();
    server.closeAllConnections();upstream.closeAllConnections();
    await Promise.all([new Promise(resolve=>server.close(resolve)),new Promise(resolve=>upstream.close(resolve)),new Promise(resolve=>mesh.close(resolve))]);
  });
  return {proxy,active,held,remotes,calls,raw,open,release,requests,origin,diagnostics};
}
function rejected(ws){
  return bounded(new Promise((resolve,reject)=>{
    ws.once('unexpected-response',(_req,response)=>{const status=response.statusCode;response.resume();ws.terminate();resolve(status);});
    ws.once('open',()=>reject(new Error('Unexpected authorized WebSocket upgrade')));
  }),'rejected upgrade');
}

test('ending one browser session closes both socket directions but preserves other sessions and grants',async t=>{
  const f=await fixture(t);
  const a1=await f.open('a','a1'),a2=await f.open('a','a2'),b=await f.open('b','b'),grant=await f.open('grant','grant'),unscoped=await f.open('unscoped','unscoped');
  const stopped=[closed(a1),closed(a2),closed(f.remotes.get('a1')),closed(f.remotes.get('a2'))];
  assert.equal(f.proxy.closeSession('browser-A'),2);
  await bounded(Promise.all(stopped),'session close');
  assert.equal(f.proxy.closeSession('browser-A'),0);
  assert.equal(f.proxy.closeSession('unknown'),0);
  assert.equal(f.proxy.closeSession(undefined),0);
  await echo(b,'other browser retained');await echo(grant,'independent grant retained');await echo(unscoped,'private helper retained');
});

test('ending a session aborts its pending upstream upgrade without touching another account',async t=>{
  const f=await fixture(t,{holdTags:new Set(['pending-a'])});
  const b=await f.open('b','b'),a=f.raw('a','pending-a');
  let opened=false;a.on('open',()=>{opened=true;});
  const pending=await until(()=>f.held.get('pending-a'),'pending upgrade');
  const stopped=[closed(a),new Promise(resolve=>pending.socket.once('close',resolve))];
  assert.equal(f.proxy.closeSession('browser-A'),1);
  await bounded(Promise.all(stopped),'pending abort');
  assert.equal(opened,false);assert.equal(pending.peerEnded,true);assert.equal(pending.socket.destroyed,true);
  await echo(b,'unrelated browser retained');
});

test('a session ending while initial authentication is pending cannot complete a late authorized upgrade',async t=>{
  const gate=deferred(),entered=deferred();
  const f=await fixture(t,{onAuthenticate:({key,principal,count})=>{
    if(key==='a'&&count===1){entered.resolve(principal);return gate.promise;}
    return principal;
  }});
  const a=f.raw('a','late-a'),response=rejected(a);
  const captured=await bounded(entered.promise,'authentication entry');
  f.active.delete('a');assert.equal(f.proxy.closeSession('browser-A'),0);
  gate.resolve(captured);
  assert.equal(await response,401);
  const upstream=await until(()=>f.remotes.get('late-a'),'late upstream');
  await bounded(closed(upstream),'late upstream closure');
  assert.equal(f.proxy.closeSession('browser-A'),0);
  const b=await f.open('b','b');await echo(b,'valid account retained');
});

test('a changed delegated cookie is rejected before exposing a pending upstream socket',async t=>{
  const f=await fixture(t,{holdTags:new Set(['changed-a'])});
  const a=f.raw('a','changed-a'),response=rejected(a);
  await until(()=>f.held.get('changed-a'),'pending changed identity');
  f.active.set('a',{...f.active.get('a'),meshCookie:'synthetic-refreshed-cookie'});
  f.release('changed-a');
  assert.equal(await response,401);
  await bounded(closed(await until(()=>f.remotes.get('changed-a'),'changed upstream')),'changed upstream closure');
  assert.equal(f.proxy.closeSession('browser-A'),0);
});

test('client and upstream close events release their session entries idempotently',async t=>{
  const f=await fixture(t),a=await f.open('a','a'),b=await f.open('b','b');
  const stoppedA=Promise.all([closed(a),closed(f.remotes.get('a'))]);a.close();
  await bounded(stoppedA,'client-initiated close');assert.equal(f.proxy.closeSession('browser-A'),0);
  const stoppedB=Promise.all([closed(b),closed(f.remotes.get('b'))]);f.remotes.get('b').close();
  await bounded(stoppedB,'upstream-initiated close');assert.equal(f.proxy.closeSession('browser-B'),0);
});

test('session expiry closes only that account and global shutdown closes all remaining sockets',async t=>{
  const f=await fixture(t);
  f.active.get('a').expiresAt=Math.ceil(Date.now()/1000)+2;
  f.active.get('b').expiresAt=Math.ceil(Date.now()/1000)+60;
  const a=await f.open('a','expiring-a'),b=await f.open('b','lasting-b');
  await bounded(Promise.all([closed(a),closed(f.remotes.get('expiring-a'))]),'session expiry',6000);
  assert.equal(f.proxy.closeSession('browser-A'),0);
  await echo(b,'unexpired session retained');
  const stopped=Promise.all([closed(b),closed(f.remotes.get('lasting-b'))]);f.proxy.close();
  await bounded(stopped,'proxy shutdown');
  assert.equal(f.proxy.closeSession('browser-B'),0);
  assert.equal(await rejected(f.raw('b','after-shutdown')),503);
});

test('authenticated native sockets cannot replace the gateway identity through query credentials',async t=>{
  const f=await fixture(t);
  const query='auth=old-account-B&auth=another-B&%61uth=encoded-B&Auth=case-B&user=bob&pass=wrong&token=123456&[auth]=leading-B&auth[]=array-B&auth[x]=nested-B&auth[=unclosed-B&x[token]=nested-token&id=owned-relay&p=2&rauth=agent-side';
  const ws=await f.open('a','query-bound',query);
  const request=f.requests.get('query-bound'),url=new URL(request.url,f.origin);
  assert.equal(request.cookie,'synthetic-mesh-A');
  assert.deepEqual([...url.searchParams],[['tag','query-bound'],['id','owned-relay'],['p','2'],['rauth','agent-side']]);
  await echo(ws,'verified account retained');
});

test('authenticated native HTTP uses only the verified delegated cookie',async t=>{
  const f=await fixture(t);
  const response=await fetch(f.origin+'/console/?auth=old-account-B&%75ser=bob&[pass]=secret&token=123456&view=devices',{
    headers:{Cookie:'test-session=a',Authorization:'Bearer caller-token','X-MeshAuth':'caller-native-credential'}
  });
  assert.equal(response.status,200);
  const request=await response.json(),url=new URL(request.url,f.origin);
  assert.equal(request.cookie,'synthetic-mesh-A');
  assert.deepEqual([...url.searchParams],[['view','devices']]);
  assert.equal(request.authorization,undefined);
  assert.equal(request.meshAuth,undefined);
});


test('directory unavailability and denial fail closed with distinct safe WebSocket diagnostics',async t=>{
  const f=await fixture(t,{onAuthenticate:({key,principal})=>{
    if(key==='a')throw Object.assign(new Error('private diagnostic marker'),{code:'AD_DIRECTORY_UNAVAILABLE'});
    if(key==='b')throw Object.assign(new Error('private diagnostic marker'),{code:'AD_DIRECTORY_DENIED'});
    return principal;
  }});
  assert.equal(await rejected(f.raw('a','sensitive-query')),503);
  assert.equal(await rejected(f.raw('b','sensitive-query')),403);
  assert.equal(f.remotes.size,0);
  assert.deepEqual(f.diagnostics.map(({stage,status})=>({stage,status})),[
    {stage:'authentication-error',status:503},{stage:'authentication-error',status:403}
  ]);
  assert.doesNotMatch(JSON.stringify(f.diagnostics),/private diagnostic marker|sensitive-query|synthetic-mesh/);
});

test('successful WebSocket emits only bounded handshake metadata',async t=>{
  const f=await fixture(t);
  const a=await f.open('a','sensitive-query');
  await echo(a,'authorized payload');
  assert.equal(f.diagnostics.length,1);
  assert.deepEqual(Object.keys(f.diagnostics[0]).sort(),['elapsedMs','event','kind','stage','status']);
  assert.equal(f.diagnostics[0].status,101);
  assert.equal(f.diagnostics[0].stage,'upgraded');
  assert.doesNotMatch(JSON.stringify(f.diagnostics),/sensitive-query|synthetic-mesh|authorized payload/);
});
