import { randomBytes,randomInt,randomUUID,createHash,timingSafeEqual } from 'node:crypto';
const fault=(code,status=409)=>Object.assign(new Error(code),{code,status});
const hash=s=>createHash('sha256').update(s).digest();
const matches=(s,h)=>typeof s==='string'&&/^[A-Za-z0-9_-]{43}$/.test(s)&&timingSafeEqual(hash(s),h);
const idValid=s=>typeof s==='string'&&/^\d{9}$/.test(s);
const keys=new Set(['Enter','Tab','Escape','Backspace','Delete','ArrowUp','ArrowDown','ArrowLeft','ArrowRight','Home','End','PageUp','PageDown']);
const point=(x,y)=>[x,y].every(n=>Number.isFinite(n)&&n>=0&&n<1);
const cleanEvent=e=>{
  if(e?.kind==='click'&&['left','right'].includes(e.button)&&point(e.x,e.y))return {kind:'click',button:e.button,x:e.x,y:e.y};
  if(e?.kind==='move'&&point(e.x,e.y))return {kind:'move',x:e.x,y:e.y};
  if(e?.kind==='drag'&&point(e.x,e.y)&&point(e.toX,e.toY))return {kind:'drag',x:e.x,y:e.y,toX:e.toX,toY:e.toY};
  if(e?.kind==='wheel'&&point(e.x,e.y)&&Number.isInteger(e.steps)&&e.steps!==0&&Math.abs(e.steps)<=3)return {kind:'wheel',x:e.x,y:e.y,steps:e.steps};
  if(e?.kind==='key'&&keys.has(e.key))return {kind:'key',key:e.key};
  if(e?.kind==='text'&&typeof e.text==='string'&&e.text.length<=32&&e.text.length>0&&!/[\x00-\x1f\x7f]/.test(e.text))return {kind:'text',text:e.text};
  throw fault('INVALID_INPUT',400);
};
// Attended session registry. No OS access, permanent device enrollment, or credentials.
export class AttendedRegistry {
 constructor({now=Date.now,limit=24,audit=()=>{}}={}){this.now=now;this.limit=limit;this.audit=audit;this.hosts=new Map();this.rate=new Map();}
 reap(){const t=this.now();for(const [id,h] of this.hosts){const r=h.request;if(r&&(['pending','active'].includes(r.state))&&(r.until<=t||r.operatorSeen<t-12000))this.end(h,'expired');const waitingForLocalConsent=r?.state==='pending'&&r.until>t&&r.operatorSeen>=t-12000;if((h.last<t-15000&&!waitingForLocalConsent)||h.created<t-3600000){this.end(h,'offline');this.hosts.delete(id);continue;}}for(const [key,v] of this.rate)if(v.until<=t)this.rate.delete(key);}
 throttle(key,max,window=60000){this.reap();let v=this.rate.get(key);if(!v){if(this.rate.size>=4096)throw fault('RATE_LIMIT',429);v={count:0,until:this.now()+window};this.rate.set(key,v);}if(++v.count>max)throw fault('RATE_LIMIT',429);}
 register(ip){this.throttle('host:'+ip,6);if(this.hosts.size>=this.limit)throw fault('CAPACITY',503);let id;do{id=String(randomInt(100000000,1000000000));}while(this.hosts.has(id));const token=randomBytes(32).toString('base64url'),t=this.now();this.hosts.set(id,{id,secret:hash(token),created:t,last:t,request:null});return {id,token};}
 host(id,token){this.reap();const h=this.hosts.get(id);if(!h||!matches(token,h.secret))throw fault('HOST_UNAVAILABLE',401);h.last=this.now();return h;}
 end(h,state){const r=h.request;if(!r||!['pending','active'].includes(r.state))return; r.state=state;r.frame=null;r.events=[];this.audit({event:'attended.'+state,requestId:r.id,operator:r.owner});}
 publicRequest(r){return r?{requestId:r.id,state:r.state,operator:r.label,control:r.control,expiresAt:r.until,monitors:r.monitors,monitor:r.monitor,displayRevision:r.displayRevision,capturePaused:r.capturePaused,pointerGestures:r.pointerGestures}:null;}
 request(ctx,id,control){this.throttle('operator:'+ctx.userId,12);if(!idValid(id)||typeof control!=='boolean')throw fault('INVALID_REQUEST',400);const h=this.hosts.get(id);if(!h||h.last<this.now()-10000)throw fault('HOST_UNAVAILABLE',404);if(h.request&&['pending','active'].includes(h.request.state))throw fault('HOST_BUSY');const t=this.now();const r={id:randomUUID(),owner:ctx.userId,session:ctx.sessionId,label:String(ctx.email||ctx.displayName||ctx.userId).slice(0,200),control,state:'pending',until:t+90000,operatorSeen:t,frame:null,seq:0,events:[],monitors:1,monitor:0,displayRevision:0,capturePaused:false,minInputSeq:1,pointerGestures:false};h.request=r;this.audit({event:'attended.request',requestId:r.id,operator:r.owner,control});return this.publicRequest(r);}
 owner(ctx,id,requestId){this.reap();const h=this.hosts.get(id),r=h?.request;if(!r||r.id!==requestId||r.owner!==ctx.userId||r.session!==ctx.sessionId)throw fault('REQUEST_UNAVAILABLE',404);r.operatorSeen=this.now();return [h,r];}
 pollHost(id,token){const h=this.host(id,token),r=h.request;const queued=r?.events.splice(0)||[];const events=r?.state==='active'&&r.control&&!r.capturePaused&&r.frame&&this.now()-r.frame.at<=3000?queued:[];return {request:this.publicRequest(r),events};}
 decide(id,token,requestId,accept,monitors=1,pointerGestures=false){const h=this.host(id,token),r=h.request;if(!r||r.id!==requestId||r.state!=='pending'||typeof accept!=='boolean')throw fault('REQUEST_UNAVAILABLE');if(typeof pointerGestures!=='boolean')throw fault('INVALID_POINTER_CAPABILITY',400);if(!Number.isInteger(monitors)||monitors<1||monitors>16)throw fault('INVALID_MONITORS',400);if(!accept)this.end(h,'rejected');else{r.state='active';r.monitors=monitors;r.pointerGestures=pointerGestures;r.until=this.now()+1800000;this.audit({event:'attended.accepted',requestId:r.id,operator:r.owner,control:r.control});}return this.publicRequest(r);}
 frame(id,token,requestId,jpeg,monitor=0,displayRevision=0,cursor=null){const h=this.host(id,token),r=h.request;if(!r||r.id!==requestId||r.state!=='active')throw fault('NOT_ACCEPTED',403);if(monitor!==r.monitor||displayRevision!==r.displayRevision)throw fault('DISPLAY_CHANGED');if(cursor!==null&&(!r.pointerGestures||!point(cursor?.x,cursor?.y)))throw fault('INVALID_CURSOR',400);if(typeof jpeg!=='string'||jpeg.length>1400000||!/^\/9j\/[A-Za-z0-9+/]+={0,2}$/.test(jpeg))throw fault('INVALID_FRAME',400);const b=Buffer.from(jpeg,'base64');if(b.length<4||b.at(-2)!==255||b.at(-1)!==217)throw fault('INVALID_FRAME',400);if(r.frame&&r.frame.at>this.now()-100)throw fault('RATE_LIMIT',429);r.capturePaused=false;r.frame={seq:++r.seq,jpeg,at:this.now(),monitor,displayRevision,cursor:cursor===null?null:{x:cursor.x,y:cursor.y}};return {seq:r.seq};}
 pause(id,token,requestId,monitor,displayRevision){const h=this.host(id,token),r=h.request;if(!r||r.id!==requestId||r.state!=='active')throw fault('NOT_ACCEPTED',403);if(monitor!==r.monitor||displayRevision!==r.displayRevision)throw fault('DISPLAY_CHANGED');r.capturePaused=true;r.minInputSeq=r.seq+1;r.frame=null;r.events=[];return {paused:true};}
 select(ctx,id,requestId,monitor){const [,r]=this.owner(ctx,id,requestId);if(r.state!=='active')throw fault('NOT_ACCEPTED',403);if(!Number.isInteger(monitor)||monitor<0||monitor>=r.monitors)throw fault('INVALID_MONITOR',400);if(r.monitor!==monitor){r.monitor=monitor;r.displayRevision++;r.minInputSeq=r.seq+1;r.frame=null;r.events=[];r.capturePaused=false;}return this.publicRequest(r);}
 status(ctx,id,requestId){const [,r]=this.owner(ctx,id,requestId);return {...this.publicRequest(r),frame:r.state==='active'?r.frame:null};}
 input(ctx,id,requestId,seq,event){const [,r]=this.owner(ctx,id,requestId);if(r.state!=='active'||!r.control)throw fault('CONTROL_NOT_ACCEPTED',403);if(r.capturePaused||!r.frame||!Number.isInteger(seq)||seq<Math.max(r.minInputSeq,r.seq-20)||seq>r.seq||this.now()-r.frame.at>3000)throw fault('STALE_FRAME');const clean=cleanEvent(event);if(['move','drag','wheel'].includes(clean.kind)&&!r.pointerGestures)throw fault('POINTER_GESTURES_UNAVAILABLE',409);if(clean.kind==='move'&&r.events.at(-1)?.kind==='move'){r.events[r.events.length-1]=clean;return {queued:true};}if(r.events.length>=24)throw fault('INPUT_QUEUE_FULL',429);r.events.push(clean);return {queued:true};}
 stopHost(id,token,requestId){const h=this.host(id,token);if(h.request?.id!==requestId)throw fault('REQUEST_UNAVAILABLE');this.end(h,'stopped');return {state:h.request.state};}
 stopOperator(ctx,id,rid){const [h,r]=this.owner(ctx,id,rid);this.end(h,'stopped');return {state:r.state};}
}
export function installAttended({app,api,registry,parseJson,allowedOperators}){
 const handle=fn=>(req,res)=>{try{res.json(fn(req));}catch(e){res.status(e.status||500).json({error:{code:e.status?e.code:'INTERNAL_ERROR'}});}};
 const token=req=>String(req.headers.authorization||'').replace(/^Bearer /,'');
 const operator=req=>{if(!allowedOperators.has(req.abitPrincipal.userId))throw fault('OPERATOR_DENIED',403);return req.abitPrincipal;};
 const p='/attended-host';
 app.post(p+'/register',parseJson,handle(req=>registry.register(req.ip)));
 app.post(p+'/:id/poll',parseJson,handle(req=>registry.pollHost(req.params.id,token(req))));
 app.post(p+'/:id/decision',parseJson,handle(req=>registry.decide(req.params.id,token(req),req.body.requestId,req.body.accept,req.body.monitors,req.body.pointerGestures)));
 app.post(p+'/:id/frame',parseJson,handle(req=>registry.frame(req.params.id,token(req),req.body.requestId,req.body.jpeg,req.body.monitor,req.body.displayRevision,req.body.cursor)));
 app.post(p+'/:id/pause',parseJson,handle(req=>registry.pause(req.params.id,token(req),req.body.requestId,req.body.monitor,req.body.displayRevision)));
 app.post(p+'/:id/stop',parseJson,handle(req=>registry.stopHost(req.params.id,token(req),req.body.requestId)));
 api.post('/attended/request',handle(req=>registry.request(operator(req),req.body.id,req.body.control)));
 api.post('/attended/select',handle(req=>registry.select(operator(req),req.body.id,req.body.requestId,req.body.monitor)));
 api.post('/attended/status',handle(req=>registry.status(operator(req),req.body.id,req.body.requestId)));
 api.post('/attended/input',handle(req=>registry.input(operator(req),req.body.id,req.body.requestId,req.body.seq,req.body.event)));
 api.post('/attended/stop',handle(req=>registry.stopOperator(operator(req),req.body.id,req.body.requestId)));
}
