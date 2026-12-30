import http from 'node:http';
import https from 'node:https';

// Mesh sessions are created on the trusted loopback connection. Outer client
// identity headers must not replace that peer and invalidate IP-bound cookies.
const CLIENT_IDENTITY_HEADERS=new Set(["cf-connecting-ip","cf-connecting-ipv6","cf-pseudo-ipv4","cf-visitor","true-client-ip","x-real-ip","x-client-ip","x-cluster-client-ip","fastly-client-ip","x-envoy-external-address"]);

const WEBSOCKETS=new Set(['/console/agent.ashx','/console/meshrelay.ashx','/console/devicefile.ashx','/console/agenttransfer.ashx']);
const DOWNLOADS=new Set(['/console/meshagents','/console/agentdownload.ashx']);
// User-authenticated WebSockets must pass the gateway's account/status/expiry
// checks. These public routes carry only native agent-side transport. Native
// Express parses percent-encoded and bracketed query keys; inspect every decoded
// key (including duplicates), not just URLSearchParams.get('auth').
const USER_AUTH_QUERY=/(?:^|\[)(?:auth|user|pass|token)(?:$|\[|\])/i;
function hasUserAuthenticationQuery(url){
  for(const key of url.searchParams.keys())if(USER_AUTH_QUERY.test(key))return true;
  return false;
}
const HOP=new Set(['connection','keep-alive','proxy-authenticate','proxy-authorization','te','trailer','transfer-encoding','upgrade']);
export function createAgentProxy({publicUrl,meshAgentBaseUrl,tlsCa}){
  const origin=new URL(publicUrl).origin,base=new URL(meshAgentBaseUrl),sockets=new Set();
  if(base.pathname!=='/console/'||base.username||base.password||base.hash||base.search)throw new Error('Native agent listener must use /console/ without credentials');
  if(base.protocol!=='https:'&&!(base.protocol==='http:'&&['127.0.0.1','localhost','[::1]'].includes(base.hostname)))throw new Error('Native agent listener requires TLS or explicit loopback');
  const transport=base.protocol==='https:'?https:http;
  const route=req=>{try{return new URL(req.originalUrl||req.url,origin).pathname;}catch{return '';}};
  const matchesHttp=req=>req.method==='GET'&&DOWNLOADS.has(route(req));
  const matchesUpgrade=req=>req.method==='GET'&&WEBSOCKETS.has(route(req));
  function headers(req,upgrade){
    const result={};
    for(const [key,value]of Object.entries(req.headers)){
      if(HOP.has(key)||CLIENT_IDENTITY_HEADERS.has(key)||key.startsWith('x-forwarded-')||['host','cookie','authorization','x-meshauth','origin','forwarded','x-forwarded-for','x-forwarded-host','x-forwarded-proto'].includes(key))continue;
      result[key]=value;
    }
    result.host=base.host;
    result.origin=origin;
    if(new URL(origin).protocol==='https:')result['x-forwarded-proto']='https';
    if(upgrade){result.connection='Upgrade';result.upgrade='websocket';}
    return result;
  }
  function responseHeaders(headers,upgrade){
    const result={};
    for(const [key,value]of Object.entries(headers))if(key!=='set-cookie'&&(upgrade||!HOP.has(key)))result[key]=value;
    result['cache-control']='no-store';return result;
  }
  function target(req){
    const url=new URL(req.originalUrl||req.url,base);
    if(url.origin!==base.origin)throw new Error('Native path origin mismatch');
    return url;
  }
  function middleware(req,res,next){
    if(!matchesHttp(req))return next();
    if(req.headers.origin&&req.headers.origin!==origin)return res.status(403).end();
    let request;
    try{
      request=transport.request(target(req),{method:'GET',headers:headers(req,false),ca:tlsCa,rejectUnauthorized:true},response=>{
        res.writeHead(response.statusCode||502,responseHeaders(response.headers,false));response.pipe(res);
      });
      request.setTimeout(30000,()=>request.destroy());
      request.on('error',()=>{if(!res.headersSent)res.status(502).json({error:{code:'AGENT_LISTENER_UNAVAILABLE'}});else res.destroy();});
      req.on('aborted',()=>request.destroy());res.on('close',()=>request.destroy());
      request.end();
    }catch{if(!res.headersSent)res.status(502).end();}
  }
  async function upgrade(req,socket,head){
    if(!matchesUpgrade(req))return false;
    const fail=code=>{if(!socket.destroyed)socket.end('HTTP/1.1 '+code+'\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');};
    if(req.headers.origin&&req.headers.origin!==origin){fail('403 Forbidden');return true;}
    try{
      const url=target(req);
      if(hasUserAuthenticationQuery(url)){fail('403 Forbidden');return true;}
      const request=transport.request(url,{headers:headers(req,true),ca:tlsCa,rejectUnauthorized:true});
      request.setTimeout(30000,()=>request.destroy());socket.on('close',()=>request.destroy());socket.on('error',()=>request.destroy());
      request.on('upgrade',(response,remote,remoteHead)=>{
        remote.setTimeout(0);
        socket.write('HTTP/1.1 101 Switching Protocols\r\n'+Object.entries(responseHeaders(response.headers,true)).map(([key,value])=>key+': '+value).join('\r\n')+'\r\n\r\n');
        sockets.add(socket);sockets.add(remote);
        const done=()=>{sockets.delete(socket);sockets.delete(remote);socket.destroy();remote.destroy();};
        socket.on('close',done);socket.on('error',done);remote.on('close',done);remote.on('error',done);
        if(head.length)remote.write(head);if(remoteHead.length)socket.write(remoteHead);
        socket.pipe(remote);remote.pipe(socket);
      });
      request.on('response',response=>{response.resume();fail('502 Bad Gateway');});
      request.on('error',()=>fail('502 Bad Gateway'));request.end();
    }catch{fail('502 Bad Gateway');}
    return true;
  }
  return {matchesHttp,matchesUpgrade,middleware,upgrade,close(){for(const socket of sockets)socket.destroy();sockets.clear();}};
}
