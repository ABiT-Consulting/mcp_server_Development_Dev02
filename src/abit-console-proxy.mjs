import http from 'node:http';
import {readFileSync} from 'node:fs';
const recovery = readFileSync(new URL('./abit-console-recovery.js',import.meta.url),'utf8');
const controls = new Map(['meshcentral.js','meshcentral-min.js'].map(name => [
  '/console/scripts/'+name,
  readFileSync(new URL(import.meta.resolve('meshcentral/public/scripts/'+name)),'utf8')+'\n'+recovery
]));
import https from 'node:https';

// Mesh sessions are created on the trusted loopback connection. Outer client
// identity headers must not replace that peer and invalidate IP-bound cookies.
const CLIENT_IDENTITY_HEADERS=new Set(["cf-connecting-ip","cf-connecting-ipv6","cf-pseudo-ipv4","cf-visitor","true-client-ip","x-real-ip","x-client-ip","x-cluster-client-ip","fastly-client-ip","x-envoy-external-address"]);

const HOP_HEADERS = new Set(['connection','keep-alive','proxy-authenticate','proxy-authorization','te','trailer','transfer-encoding','upgrade']);
// The gateway's verified account is the sole user authority for this proxy.
// Native query credentials otherwise override the injected session cookie.
const USER_AUTH_QUERY = /(?:^|\[)(?:auth|user|pass|token)(?:$|\[|\])/i;
function sessionBoundTarget(value, upstream) {
  const target = new URL(value, upstream);
  const keys = [...target.searchParams.keys()].filter(key => USER_AUTH_QUERY.test(key));
  for (const key of keys) target.searchParams.delete(key);
  return target;
}
export function createConsoleProxy({publicUrl,meshBaseUrl,authenticate,tlsCa,websocketDiagnostic=()=>{}}) {
  const publicOrigin=new URL(publicUrl).origin,upstream=new URL(meshBaseUrl),connections=new Set(),sessions=new Map();
  let closed=false;
  if(upstream.pathname!=='/console/'||upstream.search||upstream.hash)throw new Error('MeshCentral must use the console domain at /console/');
  if(!['http:','https:'].includes(upstream.protocol))throw new Error('Unsupported console transport');
  if(upstream.protocol==='http:'&&!['localhost','127.0.0.1','[::1]'].includes(upstream.hostname))throw new Error('Remote console transport requires verified TLS');
  const transport=upstream.protocol==='https:'?https:http;

  function finish(connection,status){
    if(connection.closed)return;
    connection.closed=true;
    clearTimeout(connection.timer);
    connections.delete(connection);
    if(connection.sessionId){
      const owned=sessions.get(connection.sessionId);
      owned?.delete(connection);
      if(owned?.size===0)sessions.delete(connection.sessionId);
    }
    connection.request?.destroy();
    connection.remote?.destroy();
    if(status&&!connection.socket.destroyed)connection.socket.end('HTTP/1.1 '+status+' \r\nConnection: close\r\nContent-Length: 0\r\n\r\n',()=>connection.socket.destroy());
    else connection.socket.destroy();
  }
  function setExpiry(connection,ctx){
    clearTimeout(connection.timer);
    connection.timer=null;
    if(ctx.expiresAt===undefined)return true;
    if(typeof ctx.expiresAt!=='number'||!Number.isFinite(ctx.expiresAt))return false;
    const deadline=ctx.expiresAt*1000;
    if(!Number.isFinite(deadline))return false;
    const arm=()=>{
      const remaining=deadline-Date.now();
      if(remaining<=0){finish(connection);return;}
      connection.timer=setTimeout(arm,Math.min(remaining,2147483647));
      connection.timer.unref?.();
    };
    if(deadline<=Date.now())return false;
    arm();
    return !connection.closed;
  }
  function closeSession(sessionId){
    if(typeof sessionId!=='string'||!sessionId)return 0;
    const owned=[...(sessions.get(sessionId)||[])];
    for(const connection of owned)finish(connection);
    return owned.length;
  }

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
      if(key==='content-security-policy' && typeof value==='string'){
        // Mesh sees the loopback peer. Advertise the configured browser origin only.
        const endpoint=publicOrigin.replace(/^http/,'ws');
        output[key]=value.replace(/(^|;)\s*connect-src\s+[^;]*/gi, directive=>
          directive.split(/(\s+)/).map(token=>token==='wss://'+upstream.host?endpoint:token).join(''));
      }else if(key==='location'){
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
      const target=sessionBoundTarget(req.originalUrl||req.url,upstream);
      if(target.origin!==upstream.origin)return res.status(400).end();
      if((req.method==='GET'||req.method==='HEAD') && controls.has(target.pathname)){
        res.writeHead(200,{'Content-Type':'application/javascript; charset=utf-8','Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff'});
        res.end(req.method==='GET'?controls.get(target.pathname):undefined);
        return;
      }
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
    // Only fixed labels and elapsed time: never log URL/query, cookies, account,
    // credentials, forwarded headers, or raw upstream exception text.
    const started=Date.now();
    const kind=req.url?.split('?')[0]==='/console/control.ashx'?'control':'other';
    const report=(stage,status)=>{reported=true;try{websocketDiagnostic({event:'console.websocket',kind,stage,status,elapsedMs:Math.max(0,Date.now()-started)});}catch{/* diagnostics must not affect access */}};
    let connection;
    let reported=false;
    socket.once('close',()=>{if(!reported)report('closed-before-upgrade',499);});
    // The client can reset while asynchronous directory/session authorization is
    // pending, before a connection object exists.
    socket.on('error',()=>{if(connection)finish(connection);else socket.destroy();});
    const fail=(code,stage)=>{report(stage,Number(code.slice(0,3)));if(!socket.destroyed)socket.end('HTTP/1.1 '+code+' \r\nConnection: close\r\nContent-Length: 0\r\n\r\n',()=>socket.destroy());};
    const authFailure=error=>error?.code==='AD_DIRECTORY_UNAVAILABLE'?'503 Service Unavailable':error?.code==='AD_DIRECTORY_DENIED'?'403 Forbidden':'401 Unauthorized';
    try{
      if(closed){fail('503 Service Unavailable','shutdown');return true;}
      if(req.headers.origin!==publicOrigin){fail('403 Forbidden','origin');return true;}
      const ctx=await authenticate(req);
      if(!ctx){fail('401 Unauthorized','authentication');return true;}
      if(closed||socket.destroyed){fail('503 Service Unavailable','client-closed-or-shutdown');return true;}
      const target=sessionBoundTarget(req.url,upstream);
      if(target.origin!==upstream.origin){fail('400 Bad Request','target');return true;}
      connection={socket,remote:null,request:null,sessionId:typeof ctx.sessionId==='string'&&ctx.sessionId?ctx.sessionId:null,timer:null,closed:false};
      connections.add(connection);
      if(connection.sessionId){
        let owned=sessions.get(connection.sessionId);
        if(!owned)sessions.set(connection.sessionId,owned=new Set());
        owned.add(connection);
      }
      socket.on('close',()=>finish(connection));
      if(!setExpiry(connection,ctx)){report('expired',401);finish(connection,'401 Unauthorized');return true;}
      const outgoingRequest=transport.request(target,{headers:outgoing(req,ctx,true),ca:tlsCa,rejectUnauthorized:true});
      connection.request=outgoingRequest;
      outgoingRequest.setTimeout(30000,()=>{if(!connection.closed)report('upstream-timeout',502);finish(connection,'502 Bad Gateway');});
      outgoingRequest.on('upgrade',async(response,remote,remoteHead)=>{
        if(connection.closed){remote.destroy();return;}
        connection.remote=remote;
        remote.setTimeout(0);
        remote.on('error',()=>finish(connection));
        remote.on('close',()=>finish(connection));
        try{
          // A login switch may complete while authentication or the upstream
          // upgrade is pending. Never expose a stale delegated connection.
          const current=await authenticate(req);
          if(connection.closed||closed){finish(connection);return;}
          if(!current||current.sessionId!==ctx.sessionId||current.userId!==ctx.userId||current.meshCookie!==ctx.meshCookie||!setExpiry(connection,current)){
            report('reauthentication',401);finish(connection,'401 Unauthorized');return;
          }
          report('upgraded',101);
          const headers=replyHeaders(response.headers,true);
          socket.write('HTTP/1.1 101 Switching Protocols\r\n'+Object.entries(headers).map(([k,v])=>k+': '+v).join('\r\n')+'\r\n\r\n');
          if(head.length)remote.write(head);if(remoteHead.length)socket.write(remoteHead);
          socket.pipe(remote);remote.pipe(socket);
        }catch(error){const status=authFailure(error);if(!connection.closed)report('reauthentication',Number(status.slice(0,3)));finish(connection,status);}
      });
      outgoingRequest.on('response',response=>{response.resume();if(!connection.closed)report('upstream-rejected',Number(response.statusCode)||502);finish(connection,'502 Bad Gateway');});
      outgoingRequest.on('error',()=>{if(!connection.closed)report('upstream-error',502);finish(connection,'502 Bad Gateway');});
      outgoingRequest.end();
      return true;
    }catch(error){
      const status=authFailure(error);
      if(connection){report('authentication-error',Number(status.slice(0,3)));finish(connection,status);}else fail(status,'authentication-error');
      return true;
    }
  };
  return {middleware,upgrade,closeSession,close(){closed=true;for(const connection of [...connections])finish(connection);}};
}
