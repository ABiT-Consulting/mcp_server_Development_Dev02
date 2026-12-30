import {randomUUID} from 'node:crypto';
import {WebSocket} from 'ws';

// Fixed native console control endpoint only. No relay, client URL or credentials.
export function createConsolePolling({meshBaseUrl,tlsCa,authenticate}){
  const base=new URL(meshBaseUrl);
  const target=new URL('control.ashx',base);
  target.protocol=base.protocol==='https:'?'wss:':'ws:';
  const sessions=new Map();
  const limit=4*1024*1024;
  function drop(s){
    if(!sessions.delete(s.id))return;
    clearTimeout(s.expiry);
    s.wake?.();
    s.ws.terminate();
    s.queue.length=0;
  }
  const expire=setInterval(()=>{
    for(const s of sessions.values())if(Date.now()-s.seen>45000)drop(s);
  },5000);
  expire.unref();
  const valid=(s,c)=>c && c.sessionId===s.owner && c.userId===s.user && c.meshCookie===s.cookie &&
    (c.expiresAt===undefined || c.expiresAt*1000>Date.now());
  async function handle(req,res){
    res.set('Cache-Control','private, no-store');
    const c=req.abitPrincipal;
    if(!c.sessionId || !c.meshCookie || !c.userId || c.scope!=='dashboard' ||
       req.headers['x-abit-session']!==c.sessionId)return res.sendStatus(401);
    const {op,id,frames,seq}=req.body||{};
    if(op==='open'){
      if(sessions.size>=64 || [...sessions.values()].filter(s=>s.owner===c.sessionId).length>=4)return res.sendStatus(429);
      const ttl=Math.min(8*3600000,(c.expiresAt??Infinity)*1000-Date.now());
      if(!(ttl>0))return res.sendStatus(401);
      const ws=new WebSocket(target,{headers:{Cookie:c.meshCookie,Origin:base.origin},ca:tlsCa,
        rejectUnauthorized:true,followRedirects:false,handshakeTimeout:7000,maxPayload:limit,perMessageDeflate:false});
      const s={id:randomUUID(),ws,owner:c.sessionId,user:c.userId,cookie:c.meshCookie,
        seen:Date.now(),queue:[],size:0,seq:0,reading:false};
      sessions.set(s.id,s);
      s.expiry=setTimeout(()=>drop(s),ttl);
      ws.on('error',()=>drop(s));
      ws.on('close',()=>drop(s));
      ws.on('message',(buf,binary)=>{
        if(binary || s.size+buf.length>limit || s.queue.length>=512)return drop(s);
        s.queue.push(buf.toString());s.size+=buf.length;s.wake?.();
      });
      res.once('close',()=>{if(!res.writableFinished)drop(s);});
      await new Promise(resolve=>{ws.once('open',resolve);ws.once('close',resolve);});
      if(!sessions.has(s.id))return res.sendStatus(502);
      if(!valid(s,await authenticate(req).catch(()=>null)) || !sessions.has(s.id)){drop(s);return res.sendStatus(401);}
      console.log(JSON.stringify({event:'console.https',stage:'connected'}));
      return res.json({id:s.id});
    }
    const s=sessions.get(id);
    if(!s || !valid(s,c))return res.sendStatus(404);
    s.seen=Date.now();
    if(op==='close'){drop(s);return res.sendStatus(204);}
    if(op==='send'){
      if(seq!==s.seq)return res.sendStatus(409);
      if(!Array.isArray(frames)||!frames.length||frames.length>64 || frames.some(x=>typeof x!=='string') ||
        frames.reduce((n,f)=>n+Buffer.byteLength(f),s.ws.bufferedAmount)>limit)return res.sendStatus(400);
      if(s.ws.readyState!==WebSocket.OPEN)return res.sendStatus(410);
      s.seq++;
      for(const frame of frames)s.ws.send(frame);
      return res.sendStatus(204);
    }
    if(op!=='read')return res.sendStatus(400);
    if(s.reading)return res.sendStatus(409);
    s.reading=true;
    res.once('close',()=>{if(!res.writableFinished)drop(s);});
    try{
      if(!s.queue.length)await new Promise(resolve=>{
        const timer=setTimeout(()=>s.wake?.(),12000);
        s.wake=()=>{clearTimeout(timer);s.wake=null;resolve();};
      });
      if(!sessions.has(id))return res.sendStatus(410);
      if(!valid(s,await authenticate(req).catch(()=>null)) || !sessions.has(id)){drop(s);return res.sendStatus(401);}
      s.size=0;
      return res.json({frames:s.queue.splice(0)});
    }finally{s.reading=false;}
  }
  return {handle,closeSession(id){for(const s of sessions.values())if(s.owner===id)drop(s);},
    close(){clearInterval(expire);for(const s of sessions.values())drop(s);}};
}
