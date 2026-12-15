import http from 'node:http';
import https from 'node:https';

// Mesh sessions are created on the trusted loopback connection. Outer client
// identity headers must not replace that peer and invalidate IP-bound cookies.
const CLIENT_IDENTITY_HEADERS=new Set(["cf-connecting-ip","cf-connecting-ipv6","cf-pseudo-ipv4","cf-visitor","true-client-ip","x-real-ip","x-client-ip","x-cluster-client-ip","fastly-client-ip","x-envoy-external-address"]);

const HOP_HEADERS = new Set(['connection','keep-alive','proxy-authenticate','proxy-authorization','te','trailer','transfer-encoding','upgrade']);
export function createConsoleProxy({publicUrl,meshBaseUrl,authenticate,tlsCa}) {
  const publicOrigin=new URL(publicUrl).origin,upstream=new URL(meshBaseUrl),sockets=new Set();
  if(upstream.pathname!=='/console/'||upstream.search||upstream.hash)throw new Error('MeshCentral must use the console domain at /console/');
  if(!['http:','https:'].includes(upstream.protocol))throw new Error('Unsupported console transport');
  if(upstream.protocol==='http:'&&!['localhost','127.0.0.1','[::1]'].includes(upstream.hostname))throw new Error('Remote console transport requires verified TLS');
  const transport=upstream.protocol==='https:'?https:http;
  function outgoing(req,ctx,websocket=false) {
    const headers={};
    for(const [key,value]of Object.entries(req.headers)){
      if(HOP_HEADERS.has(key)||CLIENT_IDENTITY_HEADERS.has(key)||key.startsWith('x-forwarded-')||['cookie','authorization','x-meshauth','host','origin','forwarded','x-forwarded-for','x-forwarded-host','x-forwarded-proto'].includes(key))continue;
      headers[key]=value;
    }
    headers.host=upstream.host;
    headers.cookie=ctx.meshCookie;
    headers.origin=upstream.origin;
    // Loopback development HTTP must not trigger MeshCentral's forced HTTPS
    // redirect. Production HTTPS remains explicitly represented as HTTPS.
    if(new URL(publicOrigin).protocol==='https:')headers['x-forwarded-proto']='https';
    else if(!['localhost','127.0.0.1','[::1]'].includes(new URL(publicOrigin).hostname))headers['x-forwarded-proto']='http';
    if(websocket){headers.connection='Upgrade';headers.upgrade='websocket';}
    return headers;
  }
  function replyHeaders(headers,websocket=false) {
    const output={};
    for(const [key,value]of Object.entries(headers)){
      if(key==='set-cookie'||(!websocket&&HOP_HEADERS.has(key)))continue;
      if(key==='location'){
        const target=new URL(value,upstream);
        if(target.origin===upstream.origin)output[key]=publicOrigin+target.pathname+target.search+target.hash;
        else output[key]=value;
      }else output[key]=value;
    }
    output['cache-control']='no-store';
    return output;
  }
  function allowed(req) {
    return req.originalUrl?.startsWith('/console/')||req.url?.startsWith('/console/');
  }
  const middleware=async(req,res,next)=>{
    if(!allowed(req))return next();
    try{
      const ctx=await authenticate(req);
      if(!ctx)return res.redirect(303,'/login?returnTo='+encodeURIComponent('/console/'));
      if(!['GET','HEAD','OPTIONS'].includes(req.method)&&req.headers.origin!==publicOrigin)return res.status(403).json({error:{code:'ORIGIN_DENIED'}});
      const target=new URL(req.originalUrl||req.url,upstream);
      if(target.origin!==upstream.origin)return res.status(400).end();
      const outgoingRequest=transport.request(target,{method:req.method,headers:outgoing(req,ctx),ca:tlsCa,rejectUnauthorized:true},upstreamResponse=>{
        res.writeHead(upstreamResponse.statusCode||502,replyHeaders(upstreamResponse.headers));
        upstreamResponse.pipe(res);
      });
      outgoingRequest.setTimeout(30000,()=>outgoingRequest.destroy(new Error('Console timeout')));
      outgoingRequest.on('error',()=>{if(!res.headersSent)res.status(502).json({error:{code:'CONSOLE_UNAVAILABLE',message:'The remote console did not respond'}});else res.destroy();});
      req.on('aborted',()=>outgoingRequest.destroy());
      res.on('close',()=>outgoingRequest.destroy());
      req.pipe(outgoingRequest);
    }catch(error){next(error);}
  };
  const upgrade=async(req,socket,head)=>{
    if(!allowed(req))return false;
    const fail=code=>{if(!socket.destroyed)socket.end('HTTP/1.1 '+code+' \r\nConnection: close\r\nContent-Length: 0\r\n\r\n');};
    try{
      if(req.headers.origin!==publicOrigin){fail('403 Forbidden');return true;}
      const ctx=await authenticate(req);
      if(!ctx){fail('401 Unauthorized');return true;}
      const target=new URL(req.url,upstream);
      if(target.origin!==upstream.origin){fail('400 Bad Request');return true;}
      const outgoingRequest=transport.request(target,{headers:outgoing(req,ctx,true),ca:tlsCa,rejectUnauthorized:true});
      const abort=()=>outgoingRequest.destroy();
      socket.on('error',abort);socket.on('close',abort);
      outgoingRequest.setTimeout(30000,()=>outgoingRequest.destroy());
      outgoingRequest.on('upgrade',(response,remote,remoteHead)=>{
        remote.setTimeout(0);
        const headers=replyHeaders(response.headers,true);
        socket.write('HTTP/1.1 101 Switching Protocols\r\n'+Object.entries(headers).map(([k,v])=>k+': '+v).join('\r\n')+'\r\n\r\n');
        sockets.add(remote);sockets.add(socket);
        const done=()=>{sockets.delete(remote);sockets.delete(socket);remote.destroy();socket.destroy();};
        remote.on('error',done);socket.on('error',done);remote.on('close',done);socket.on('close',done);
        if(head.length)remote.write(head);if(remoteHead.length)socket.write(remoteHead);
        socket.pipe(remote);remote.pipe(socket);
      });
      outgoingRequest.on('response',response=>{response.resume();fail('502 Bad Gateway');});
      outgoingRequest.on('error',()=>fail('502 Bad Gateway'));
      outgoingRequest.end();
      return true;
    }catch{fail('401 Unauthorized');return true;}
  };
  return {middleware,upgrade,close(){for(const socket of sockets)socket.destroy();sockets.clear();}};
}
