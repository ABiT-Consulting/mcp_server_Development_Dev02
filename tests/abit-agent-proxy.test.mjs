import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {createRequire} from 'node:module';
import express from 'express';
import {WebSocket,WebSocketServer} from 'ws';
import {createAgentProxy} from '../src/abit-agent-proxy.mjs';

test('native forwarding permits only exact signed-agent endpoints and GET downloads',()=>{
  const proxy=createAgentProxy({publicUrl:'https://mcp.example.test',meshAgentBaseUrl:'http://127.0.0.1:3897/console/'});
  for(const endpoint of ['agent.ashx','meshrelay.ashx','devicefile.ashx','agenttransfer.ashx'])assert.equal(proxy.matchesUpgrade({method:'GET',url:'/console/'+endpoint+'?c=synthetic'}),true);
  for(const endpoint of ['control.ashx','login','meshsettings','anything/agent.ashx'])assert.equal(proxy.matchesUpgrade({method:'GET',url:'/console/'+endpoint}),false);
  assert.equal(proxy.matchesHttp({method:'GET',url:'/console/agentdownload.ashx?c=synthetic'}),true);
  assert.equal(proxy.matchesHttp({method:'POST',url:'/console/agentdownload.ashx'}),false);
  assert.equal(proxy.matchesHttp({method:'GET',url:'/console/meshsettings'}),false);
  proxy.close();
});
test('native agent relay never forwards dashboard or OAuth credentials',async()=>{
  let observedHttp,observedWs;
  const upstream=http.createServer((req,res)=>{observedHttp=req.headers;res.setHeader('Set-Cookie','upstream-private=fixture');res.end('binary fixture');});
  const wss=new WebSocketServer({server:upstream});wss.on('connection',(socket,req)=>{observedWs=req.headers;socket.on('message',data=>socket.send(data));});
  await new Promise(resolve=>upstream.listen(0,'127.0.0.1',resolve));
  const listener=http.createServer(),portReady=new Promise(resolve=>listener.listen(0,'127.0.0.1',resolve));await portReady;
  const origin='http://127.0.0.1:'+listener.address().port;
  const proxy=createAgentProxy({publicUrl:origin,meshAgentBaseUrl:'http://127.0.0.1:'+upstream.address().port+'/console/'});
  const app=express();app.use(proxy.middleware);app.use((_req,res)=>res.status(404).end());listener.on('request',app);
  listener.on('upgrade',async(req,socket,head)=>{if(!await proxy.upgrade(req,socket,head))socket.destroy();});
  try{
    const clientIdentity={"cf-connecting-ip":"198.51.100.30","cf-connecting-ipv6":"2001:db8::30","cf-pseudo-ipv4":"198.51.100.30","cf-visitor":"198.51.100.30","true-client-ip":"198.51.100.30","x-real-ip":"198.51.100.30","x-client-ip":"198.51.100.30","x-cluster-client-ip":"198.51.100.30","fastly-client-ip":"198.51.100.30","x-envoy-external-address":"198.51.100.30","x-forwarded-client-cert":"untrusted"};
    const supplied={...clientIdentity,Cookie:'dashboard=secret',Authorization:'Bearer sensitive','X-MeshAuth':'secret','X-Forwarded-For':'spoofed','X-Forwarded-Host':'evil.example','Forwarded':'for=evil'};
    const response=await fetch(origin+'/console/meshagents?id=4',{headers:supplied});assert.equal(response.status,200);assert.equal(await response.text(),'binary fixture');assert.equal(response.headers.get('set-cookie'),null);
    for(const key of ['cookie','authorization','x-meshauth','x-forwarded-for','x-forwarded-host','forwarded','x-forwarded-proto'])assert.equal(observedHttp[key],undefined);
    for(const key of Object.keys(clientIdentity))assert.equal(observedHttp[key],undefined,key);
    const socket=new WebSocket(origin.replace('http','ws')+'/console/agent.ashx',{headers:supplied});
    await new Promise((resolve,reject)=>{socket.once('open',resolve);socket.once('error',reject);});
    const answer=new Promise(resolve=>socket.once('message',data=>resolve(String(data))));socket.send('native handshake fixture');assert.equal(await answer,'native handshake fixture');
    for(const key of ['cookie','authorization','x-meshauth','x-forwarded-for','x-forwarded-host','forwarded'])assert.equal(observedWs[key],undefined);
    for(const key of Object.keys(clientIdentity))assert.equal(observedWs[key],undefined,key);
    socket.terminate();
    assert.equal((await fetch(origin+'/console/control.ashx')).status,404);
    assert.equal((await fetch(origin+'/console/meshagents',{method:'POST'})).status,404);
  }finally{proxy.close();for(const socket of wss.clients)socket.terminate();wss.close();listener.closeAllConnections();upstream.closeAllConnections();await Promise.all([new Promise(r=>listener.close(r)),new Promise(r=>upstream.close(r))]);}
});
test('remote plaintext native listener and credential-bearing URLs are refused',()=>{
  assert.throws(()=>createAgentProxy({publicUrl:'https://mcp.example.test',meshAgentBaseUrl:'http://remote.example.test/console/'}),/requires TLS/);
  assert.throws(()=>createAgentProxy({publicUrl:'https://mcp.example.test',meshAgentBaseUrl:'https://user:pass@remote.example.test/console/'}),/without credentials/);
});


async function agentFixture(){
  const forwarded=[];
  const upstream=http.createServer(),wss=new WebSocketServer({server:upstream});
  wss.on('connection',(socket,req)=>{forwarded.push(req.url);socket.on('message',data=>socket.send(data));});
  await new Promise(resolve=>upstream.listen(0,'127.0.0.1',resolve));
  const listener=http.createServer();await new Promise(resolve=>listener.listen(0,'127.0.0.1',resolve));
  const origin='http://127.0.0.1:'+listener.address().port;
  const proxy=createAgentProxy({publicUrl:origin,meshAgentBaseUrl:'http://127.0.0.1:'+upstream.address().port+'/console/'});
  listener.on('upgrade',async(req,socket,head)=>{if(!await proxy.upgrade(req,socket,head))socket.destroy();});
  return {
    origin,proxy,forwarded,
    async denied(path,headers={}){
      const client=new WebSocket(origin.replace('http','ws')+path,{headers,handshakeTimeout:2000});
      try{
        return await new Promise((resolve,reject)=>{
          client.once('unexpected-response',(_request,response)=>{response.resume();resolve(response.statusCode);});
          client.once('open',()=>reject(new Error('Anonymous user credential reached the native listener')));
          client.once('error',reject);
        });
      }finally{client.terminate();}
    },
    async echo(path){
      const client=new WebSocket(origin.replace('http','ws')+path,{handshakeTimeout:2000});
      try{
        await new Promise((resolve,reject)=>{client.once('open',resolve);client.once('error',reject);});
        const answer=new Promise((resolve,reject)=>{client.once('message',data=>resolve(String(data)));client.once('error',reject);});
        client.send('native fixture');assert.equal(await answer,'native fixture');
      }finally{client.terminate();}
    },
    async close(){
      proxy.close();for(const socket of wss.clients)socket.terminate();wss.close();
      listener.closeAllConnections();upstream.closeAllConnections();
      await Promise.all([new Promise(r=>listener.close(r)),new Promise(r=>upstream.close(r))]);
    }
  };
}

test('all anonymous agent websocket routes refuse user credentials before contacting native listener',async()=>{
  const fixture=await agentFixture();
  const attacks=[
    'auth=native-user-cookie','user=jam.kamran%40example.test&pass=fixture','token=fixture',
    'AUTH=fixture','UsEr=fixture','pAsS=fixture','ToKeN=fixture',
    '%61uth=fixture','a%75th=fixture','%75ser=fixture','p%61ss=fixture','%74oken=fixture',
    'id=safe&auth=&auth=fixture','id=safe&auth=&%61uth=fixture','rauth=agent&auth',
    'auth%5B%5D=fixture','auth%5B0%5D=fixture','auth%5Bx%5D=fixture',
    '%5Bauth%5D=fixture','%5Buser%5D=fixture','auth%5B=fixture'
  ];
  try{
    for(const endpoint of ['agent.ashx','meshrelay.ashx','devicefile.ashx','agenttransfer.ashx']){
      for(const query of attacks){
        const path='/console/'+endpoint+'?'+query;
        assert.equal(fixture.proxy.matchesUpgrade({method:'GET',url:path}),true,'denials must be handled, not fall through');
        assert.equal(await fixture.denied(path),403,endpoint+'?'+query);
      }
    }
    assert.equal(await fixture.denied('/console/meshrelay.ashx?auth=native-user-cookie',{
      Cookie:'dashboard=removed-or-stale',Authorization:'Bearer old',Origin:fixture.origin
    }),403);
    assert.deepEqual(fixture.forwarded,[]);
  }finally{await fixture.close();}
});

test('native agent rauth, id, p and purpose-bound transfer data are forwarded unchanged',async()=>{
  const fixture=await agentFixture();
  const paths=[
    '/console/agent.ashx?id=fixture-agent',
    '/console/meshrelay.ashx?id=fixture-relay&p=2&rauth=agent%2Bcookie%2Fvalue%3D',
    '/console/devicefile.ashx?id=fixture-file&p=10&rauth=agent-file-cookie',
    '/console/agenttransfer.ashx?c=purpose-bound-aft-cookie',
    '/console/meshrelay.ashx?id=auth%3Dvalue&p=2&rauth=auth%3Dagent-value'
  ];
  try{
    for(const path of paths)await fixture.echo(path);
    assert.deepEqual(fixture.forwarded,paths);
  }finally{await fixture.close();}
});

test('encoded and bracketed credential regressions match the pinned native Express query parser',()=>{
  const require=createRequire(import.meta.url);
  const nativeRequire=createRequire(require.resolve('express',{paths:[require.resolve('meshcentral/package.json')]}));
  const nativeExpress=nativeRequire('express');
  const queryParser=nativeExpress().get('query parser fn');
  assert.equal(typeof queryParser,'function');
  for(const [query,key]of [
    ['%61uth=x','auth'],['a%75th=x','auth'],['auth=&auth=x','auth'],
    ['auth%5B%5D=x','auth'],['auth%5Bx%5D=x','auth'],['%5Bauth%5D=x','auth'],
    ['%5Buser%5D=x','user'],['auth%5B=x','auth']
  ])assert.equal(Object.hasOwn(queryParser(query),key),true,query);
  assert.equal(Object.hasOwn(queryParser('%2561uth=x'),'auth'),false,'native does not decode twice');
});
