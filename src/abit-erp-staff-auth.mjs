import {Agent,request as httpsRequest} from 'node:https';
import {connect as tlsConnect} from 'node:tls';
import {randomBytes,createHash,timingSafeEqual} from 'node:crypto';
import {createStaffEligibility} from './abit-staff-eligibility.mjs';
const ERP='https://erp.abit.ai';
const method='/api/method/frappe.integrations.oauth2.';
const rand=()=>randomBytes(32).toString('base64url');
const hash=s=>createHash('sha256').update(s).digest('base64url');
const equal=(a,b)=>typeof a==='string'&&typeof b==='string'&&Buffer.byteLength(a)===Buffer.byteLength(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const deny=(status=403)=>Object.assign(Error('ERP staff authentication failed'),{code:status===503?'STAFF_UNAVAILABLE':'STAFF_DENIED',status});
const tokenOk=t=>typeof t==='string'&&t.length>15&&t.length<8192&&!/[\s\x00-\x1f]/.test(t);
async function jsonResponse(response){
 if(!response.ok)throw deny(response.status>=500||response.status===429?503:403);
 const reader=response.body?.getReader();if(!reader)throw deny();
 const chunks=[];let size=0;
 try{for(;;){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>65536)throw deny();chunks.push(Buffer.from(value));}}
 finally{await reader.cancel().catch(()=>{});}
 try{return JSON.parse(Buffer.concat(chunks).toString('utf8'));}catch{throw deny();}
}
// Only ERP traffic uses IPv4. Keep TLS hostname validation and never replay a POST.
const erpAgent=new Agent({keepAlive:true,maxSockets:32,maxFreeSockets:4,timeout:15000});
// Race only TLS handshakes, never credentials. Only one verified socket reaches HTTP.
erpAgent.createConnection=function(_options,callback){
 const pending=new Set(),timers=[];
 let done=false,attempts=0;
 function finish(error,winner){
  if(done)return;
  done=true;
  for(const timer of timers)clearTimeout(timer);
  for(const socket of pending)if(socket!==winner)socket.destroy();
  callback(error,winner);
 }
 function connect(){
  if(done)return;
  attempts++;
  const socket=tlsConnect({host:'erp.abit.ai',servername:'erp.abit.ai',port:443,family:4,autoSelectFamily:false,rejectUnauthorized:true});
  pending.add(socket);
  const fail=error=>{
   pending.delete(socket);socket.destroy();
   if(!done&&(error.code?.includes('CERT')||attempts===3&&!pending.size))finish(error);
  };
  socket.once('error',fail);
  socket.once('secureConnect',()=>{
   if(done||!socket.authorized){socket.destroy();if(!done)finish(deny(503));return;}
   socket.off('error',fail);
   finish(null,socket);
  });
 }
 timers.push(setTimeout(connect,650),setTimeout(connect,1700),setTimeout(()=>finish(Object.assign(Error('ERP connection timeout'),{code:'ETIMEDOUT'})),6500));
 connect();
};
export async function erpTransport(input,options={}){
 const url=new URL(input);
 if(url.origin!==ERP||url.username||url.password||url.hash||!url.pathname.startsWith('/api/method/')||
    options.redirect!=='error'||!options.signal||!['GET','POST'].includes(options.method||'GET'))throw deny();
 options.signal.throwIfAborted();
 const body=options.body?.toString();
 return new Promise((resolve,reject)=>{
  const req=httpsRequest(url,{agent:erpAgent,family:4,autoSelectFamily:false,rejectUnauthorized:true,
   method:options.method||'GET',signal:options.signal,
   headers:{...options.headers,'Accept-Encoding':'identity',...(body!==undefined?{'Content-Length':Buffer.byteLength(body)}:{})}
  },res=>{
   const chunks=[];let bytes=0;
   res.on('error',reject);
   res.on('data',chunk=>{bytes+=chunk.length;if(bytes>65536){reject(deny(503));res.destroy();}else chunks.push(chunk);});
   res.on('end',()=>{
    if(!res.complete||res.statusCode>=300&&res.statusCode<400)return reject(deny(503));
    const headers=new Headers();
    for(const value of res.headers['set-cookie']||[])headers.append('Set-Cookie',value);
    resolve(new Response([204,205,304].includes(res.statusCode)?null:Buffer.concat(chunks),{status:res.statusCode,headers}));
   });
  });
  req.on('error',reject);
  req.end(body);
 });
}
export function createErpStaffProvider({clientId,clientSecret,approvedUsers,publicUrl,pairingIdentity=false,fetcher=erpTransport,now=Date.now,diagnostic=()=>{}}){
 if(!/^[A-Za-z0-9._-]{8,256}$/.test(clientId)||typeof clientSecret!=='string'||clientSecret.length<16||clientSecret.length>512||/[\r\n]/.test(clientSecret))throw Error('Invalid dedicated ERP OAuth client');
 createStaffEligibility({clientId,approvedUsers,readUser:async()=>null});
 const callback=new URL('/staff/callback',publicUrl).href;
 const report=(stage,error)=>diagnostic(stage,error?.status===503?'unavailable':'denied');
 async function request(url,opts){try{return await jsonResponse(await fetcher(url,{...opts,redirect:'error',signal:AbortSignal.timeout(7000)}));}catch(e){if(e?.status)throw e;throw deny(503);}}
 async function readRetry(run){try{return await run();}catch(e){if(e?.status!==503)throw e;return run();}}
 async function post(name,data){
  return request(ERP+method+name,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded',Accept:'application/json'},body:new URLSearchParams({...data,client_id:clientId,client_secret:clientSecret})});
 }
 async function get(endpoint,token){
  return readRetry(()=>request(ERP+endpoint,{headers:{Authorization:'Bearer '+token,Accept:'application/json'}}));
 }
 const operators=new Set(approvedUsers);
 function rejectPassword(stage){diagnostic(stage,'denied');throw deny();}
 async function portalRead(sid,endpoint){
  const read=()=>request(ERP+'/api/method/'+endpoint,{headers:{Cookie:'sid='+sid,Accept:'application/json'}});
  if(endpoint==='logout')return read();
  try{return await readRetry(read);}catch(e){report(endpoint==='frappe.auth.get_logged_user'?'password-principal':'password-profile',e);throw e;}
 }
 async function passwordLogin(username,password){
  if(!operators.has(username.toLowerCase()))rejectPassword('password-allowlist');
  let response;
  try{
   response=await fetcher(ERP+'/api/method/login',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded',Accept:'application/json'},body:new URLSearchParams({usr:username,pwd:password}),redirect:'error',signal:AbortSignal.timeout(15000)});
  }catch(e){diagnostic('password-transport',['ETIMEDOUT','ABORT_ERR'].includes(e.code)?'timeout':'unavailable');throw deny(503);}
  let data;try{data=await jsonResponse(response);}catch(e){report('password-response',e);throw e;}
  if(data.verification||data.tmp_id)rejectPassword('password-challenge');
  if(!data.message)rejectPassword('password-message');
  // Accept repeated identical cookies only. A conflicting session must fail closed.
  const cookies=[...new Set(response.headers.getSetCookie().filter(c=>/^sid=/.test(c)).map(c=>c.split(';')[0].slice(4)))];
  if(cookies.length!==1)rejectPassword('password-cookie-count');
  const sid=cookies[0];
  if(!/^[-A-Za-z0-9._~]{16,256}$/.test(sid))rejectPassword('password-cookie-format');
  const tokens={sid,expiresAt:now()+PASSWORD_MAX_TTL};
  try{
   const proof=await verify(tokens);
   if(username.toLowerCase()!==proof.user)rejectPassword('password-user-mismatch');
   return {tokens,proof};
  }catch(e){await revoke(tokens);throw e;}
 }
 async function verify(tokens){
  if(tokens.sid){
   const user=(await portalRead(tokens.sid,'frappe.auth.get_logged_user')).message;
   if(typeof user!=='string'||!user.trim()||/^(guest|administrator)$/i.test(user)||user.length>254||/[\s\x00-\x1f]/.test(user))rejectPassword('password-principal-shape');
   const canonical=user.toLowerCase(),attended=operators.has(canonical);
   if(!attended)rejectPassword('password-principal-access');
   {
    const query=new URLSearchParams({doctype:'User',filters:JSON.stringify({name:user}),fieldname:JSON.stringify(pairingIdentity?['name','enabled','creation']:['name','enabled'])});
    const record=(await portalRead(tokens.sid,'frappe.client.get_value?'+query)).message;
    if(record?.name!==user)rejectPassword('password-profile-identity');
    if(record.enabled!==1&&record.enabled!==true)rejectPassword('password-profile-disabled');
    if(pairingIdentity)return {user:canonical,expiresAt:tokens.expiresAt,attended,created:record.creation};
    // The approved roster grants attended support only. ERP Desk classification
    // is not an MCP permission and can be omitted from a user's own profile.
   }
   return {user:canonical,expiresAt:tokens.expiresAt,attended};
  }
  if(!tokenOk(tokens.access))throw deny();
  let proof;try{proof=await readRetry(()=>post('introspect_token',{token:tokens.access,token_type_hint:'access_token'}));}catch(e){report('introspection-request',e);throw e;}
  if(proof.active!==true||proof.client_id!==clientId||proof.iss!==ERP||proof.aud!==clientId||!Number.isFinite(proof.exp)||proof.exp*1000<=now()||proof.exp*1000-now()>3600000||proof.scope!=='openid'){report('introspection-claims',deny());throw deny();}
  let principal;try{principal=(await get('/api/method/frappe.auth.get_logged_user',tokens.access)).message;}catch(e){report('principal-read',e);throw e;}
  const policy=createStaffEligibility({clientId,approvedUsers,readUser:async name=>{
   const query=new URLSearchParams({doctype:'User',filters:JSON.stringify({name}),fieldname:JSON.stringify(['name','enabled','user_type'])});
   return (await get('/api/method/frappe.client.get_value?'+query,tokens.access)).message;
  }});
  let staff;try{staff=await policy.authorize({issuer:ERP,clientId,active:true,user:principal});}catch(e){report('staff-eligibility',e);throw e;}
  return {user:staff.user,expiresAt:proof.exp*1000};
 }
 async function renewPasswordSession(tokens){
  if(!tokens?.sid||tokens.expiresAt<=now())throw deny();
  const proof=await verify(tokens);
  if(proof.attended!==true||proof.expiresAt<=now())throw deny();
  const expiresAt=now()+PASSWORD_MAX_TTL;
  return {tokens:{sid:tokens.sid,expiresAt},proof:{...proof,expiresAt}};
 }
 async function revoke(tokens){
  if(tokens?.sid){try{await portalRead(tokens.sid,'logout');}catch{}return;}
  for(const token of [tokens?.refresh,tokens?.access])if(tokenOk(token)){
   try{await post('revoke_token',{token});}catch{/* Provider expiry remains the fallback; no refresh is used or persisted. */}
  }
 }
 return Object.freeze({
  begin({state,challenge}){
   const url=new URL(ERP+method+'authorize');
   url.search=new URLSearchParams({client_id:clientId,redirect_uri:callback,response_type:'code',scope:'openid',state,code_challenge:challenge,code_challenge_method:'S256'});return url.href;
  },
  async complete({code,verifier}){
   let result;try{result=await post('get_token',{grant_type:'authorization_code',code,redirect_uri:callback,client_id:clientId,code_verifier:verifier});}catch(e){report('token-exchange',e);throw e;}
   const tokens={access:result.access_token,refresh:result.refresh_token};
   try{
    if(!tokenOk(tokens.access)||String(result.token_type).toLowerCase()!=='bearer'||result.scope!=='openid'){report('token-shape',deny());throw deny();}
    return {tokens,proof:await verify(tokens)};
   }catch(e){await revoke(tokens);throw e;}
  },verify,revoke,passwordLogin,renewPasswordSession
 });
}
const MAX_FLOWS=64,MAX_SESSIONS=32,FLOW_TTL=300000,SESSION_TTL=900000,PASSWORD_MAX_TTL=3600000,CHECK_TTL=5000,REMEMBER_COOKIE_TTL=400*86400000,RENEW_BEFORE=300000;
const cookieOptions={httpOnly:true,secure:true,sameSite:'lax',path:'/staff'};
function readCookie(req,name){
 const pairs=String(req.headers.cookie||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(name+'='));
 return pairs.length===1&&/^[A-Za-z0-9_-]{43}$/.test(pairs[0].slice(name.length+1))?pairs[0].slice(name.length+1):null;
}
export function createErpStaffSessions({publicUrl,provider,now=Date.now,onEnded=()=>{},diagnostic=()=>{},rememberStore=null}){
 if(new URL(publicUrl).protocol!=='https:'||!provider)throw Error('ERP staff requires HTTPS and a dedicated provider');
 const flows=new Map(),sessions=new Map(),flowName='__Secure-abit_staff_flow',sessionName='__Secure-abit_staff_session';
 let closed=false;
 const persist=s=>{
  if(s.remember&&rememberStore)rememberStore.save(s.key,{ctx:s.ctx,tokens:s.tokens,until:s.until,limit:s.limit,csrf:s.csrf});
 };
 const end=s=>{
  if(sessions.get(s.key)!==s)return;
  if(s.remember&&rememberStore)rememberStore.remove(s.key);
  sessions.delete(s.key);onEnded(s.ctx.sessionId);void provider.revoke(s.tokens);
 };
 if(rememberStore&&typeof provider.renewPasswordSession==='function'){
  for(const saved of rememberStore.load()){
   const {key,ctx,tokens,until,limit,csrf}=saved;
   if(typeof key!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(key)||ctx?.scope!=='attended-only'||
      typeof ctx.email!=='string'||ctx.userId!=='staff:'+hash(ctx.email)||typeof ctx.sessionId!=='string'||
      typeof tokens?.sid!=='string'||!Number.isFinite(until)||limit!==until||tokens.expiresAt!==until||typeof csrf!=='string'||
      until<=now()||until>now()+PASSWORD_MAX_TTL||sessions.size>=MAX_SESSIONS){
    rememberStore.remove(key);if(tokens?.sid)void provider.revoke(tokens);continue;
   }
   // Never restore a cached authorization proof. Check with ERP before any use.
   sessions.set(key,{key,ctx:Object.freeze(ctx),tokens,until,limit,csrf,remember:true,renewing:null,retryAt:0,checkedUntil:0,checking:null});
  }
 }
 const reap=()=>{for(const [key,f] of flows)if(f.until<=now())flows.delete(key);for(const s of sessions.values())if(s.until<=now())end(s);};
 const timer=setInterval(()=>{
  try{reap();}catch{return;}
  for(const s of sessions.values())if(s.remember&&s.until-now()<=RENEW_BEFORE&&(!s.retryAt||s.retryAt<=now()))void renewRemembered(s).catch(()=>{});
 },5000);timer.unref();
 const sameOrigin=req=>req.headers.origin===publicUrl&&!['cross-site','none'].includes(req.headers['sec-fetch-site']);
 const page=(res,body,status=200)=>res.status(status).set({'Cache-Control':'no-store','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"}).type('html').send('<!doctype html><html lang="en"><meta charset="utf-8"><title>ABiT Remote staff sign-in</title><main><h1>ABiT Remote — Staff support</h1>'+body+'</main></html>');
 const clear=(res,name)=>res.clearCookie(name,cookieOptions);
 function getSession(req){const raw=readCookie(req,sessionName);return raw?sessions.get(hash(raw)):null;}
 async function renewRemembered(s){
  if(!s.remember||closed||sessions.get(s.key)!==s||s.until<=now())throw deny(401);
  if(s.renewing)return s.renewing;
  // One in-flight renewal per session. No password storage or provider-denial bypass.
  s.renewing=(async()=>{
   try{
    const result=await provider.renewPasswordSession(s.tokens),proof=result.proof;
    if(closed||sessions.get(s.key)!==s||s.until<=now())throw deny(401);
    if(proof.user!==s.ctx.email||proof.attended!==true||!Number.isFinite(proof.expiresAt)||proof.expiresAt<=now()||
       proof.expiresAt>now()+PASSWORD_MAX_TTL||result.tokens?.sid!==s.tokens.sid)throw deny();
    const next={...s,tokens:result.tokens,limit:proof.expiresAt,until:proof.expiresAt};
    persist(next);
    s.tokens=next.tokens;s.limit=s.until=next.until;s.checkedUntil=Math.min(now()+CHECK_TTL,s.until);s.retryAt=0;
    diagnostic('remember-renew','verified');
   }catch(e){
    if(sessions.get(s.key)===s){
     if(e?.status===503){s.retryAt=now()+30000;onEnded(s.ctx.sessionId);diagnostic('remember-renew','unavailable');}
     else{end(s);diagnostic('remember-renew','denied');}
    }
    throw e;
   }finally{s.renewing=null;}
  })();
  return s.renewing;
 }
 async function authenticate(req){
  reap();const s=getSession(req);if(!s||closed){diagnostic('session-cookie',readCookie(req,sessionName)?'unknown':'missing');throw deny(401);}
  if(s.remember&&s.until-now()<=RENEW_BEFORE&&(!s.retryAt||s.retryAt<=now()))await renewRemembered(s);
  if(s.checkedUntil<=now()){
   if(!s.checking)s.checking=(async()=>{
    try{const proof=await provider.verify(s.tokens);if(proof.user!==s.ctx.email||proof.expiresAt<=now())throw deny();s.limit=Math.min(s.limit,proof.expiresAt);s.until=Math.min(s.until,s.limit);s.checkedUntil=Math.min(now()+CHECK_TTL,s.until);}
    catch(e){if(e?.status===503){onEnded(s.ctx.sessionId);diagnostic('session-recheck','unavailable');throw deny(503);}end(s);diagnostic('session-recheck','denied');throw deny(403);}
    finally{s.checking=null;}
   })();
   await s.checking;
  }
  if(!sessions.has(s.key)||s.until<=now())throw deny(401);
  // Browser cookies have a finite maximum lifetime; roll only after provider checks.
  if(s.remember&&req.method==='GET'&&req.res&&!req.res.headersSent&&!req._abitStaffRememberRenewed){
   const raw=readCookie(req,sessionName);
   if(raw&&hash(raw)===s.key){req._abitStaffRememberRenewed=true;req.res.cookie(sessionName,raw,{...cookieOptions,maxAge:REMEMBER_COOKIE_TTL});}
  }
  return s;
 }
 async function loginPassword(req,res,username,password,returnTo,remember=false){
  reap();
  if(closed||!sameOrigin(req)||sessions.size>=MAX_SESSIONS)throw deny(503);
  let result;
  try{
   result=await provider.passwordLogin(username,password);
   const {proof,tokens}=result;
   if(closed||proof?.attended!==true||!proof.user||!(proof.expiresAt>now())||sessions.size>=MAX_SESSIONS)throw deny();
   const renewable=remember===true&&typeof provider.renewPasswordSession==='function'&&!!tokens.sid;
   const raw=rand(),key=hash(raw),until=Math.min(now()+(remember===true?PASSWORD_MAX_TTL:SESSION_TTL),proof.expiresAt);
   const session={key,remember:renewable,renewing:null,retryAt:0,limit:Math.min(now()+PASSWORD_MAX_TTL,proof.expiresAt),ctx:Object.freeze({userId:'staff:'+hash(proof.user),email:proof.user,sessionId:rand(),scope:'attended-only'}),tokens,until,checkedUntil:Math.min(now()+CHECK_TTL,until),csrf:rand(),checking:null};
   persist(session);sessions.set(key,session);
   res.cookie(sessionName,raw,{...cookieOptions,maxAge:renewable?REMEMBER_COOKIE_TTL:until-now()});
   diagnostic('password-login','verified');
   return res.redirect(303,returnTo==='/attended'?'/staff/attended':'/staff/workspace');
  }catch(e){if(result?.tokens)void provider.revoke(result.tokens);diagnostic('password-login',e.status===503?'unavailable':'denied');throw e;}
 }
 function install(router){
  router.get('/login',(req,res)=>res.redirect(303,getSession(req)?'/staff/workspace':'/login'));
  router.post('/login',(req,res)=>{
   if(!sameOrigin(req)||closed)return page(res,'Request denied.',403);
   reap();if(flows.size>=MAX_FLOWS)return page(res,'Please retry shortly.',429);
   const previous=readCookie(req,flowName);if(previous)flows.delete(hash(previous));
   const binding=rand(),state=rand(),verifier=rand();
   flows.set(hash(binding),{state,verifier,previousSession:getSession(req)?.key||null,until:now()+FLOW_TTL});
   diagnostic('oauth-start','redirect');res.cookie(flowName,binding,{...cookieOptions,maxAge:FLOW_TTL});return res.redirect(303,provider.begin({state,challenge:hash(verifier)}));
  });
  router.get('/callback',async(req,res)=>{
   reap();const binding=readCookie(req,flowName),key=binding&&hash(binding),flow=key&&flows.get(key);
   if(!flow||!equal(req.query.state,flow.state)||typeof req.query.code!=='string'||req.query.code.length>4096||!req.query.code||req.query.error||closed){diagnostic('oauth-callback','invalid-flow');return page(res,'Sign-in expired or denied. <a href="/login">Try again</a>.',403);}
   diagnostic('oauth-callback','received');flows.delete(key);clear(res,flowName);
   if((getSession(req)?.key||null)!==flow.previousSession||sessions.size>=MAX_SESSIONS)return page(res,'Session unavailable. <a href="/login">Try again</a>.',403);
   let result;
   try{
    result=await provider.complete({code:req.query.code,verifier:flow.verifier});
    const {proof,tokens}=result;
    if(closed||flow.until<=now()||!proof?.user||proof.expiresAt<=now()||sessions.size>=MAX_SESSIONS||(getSession(req)?.key||null)!==flow.previousSession)throw deny();
    const old=getSession(req);if(old)end(old);
    const raw=rand(),sessionKey=hash(raw),sid=rand(),until=Math.min(now()+SESSION_TTL,proof.expiresAt);
    sessions.set(sessionKey,{key:sessionKey,limit:until,ctx:Object.freeze({userId:'staff:'+hash(proof.user),email:proof.user,sessionId:sid,scope:'attended-only'}),tokens,until,checkedUntil:Math.min(now()+CHECK_TTL,until),csrf:rand(),checking:null});
    diagnostic('session-created','verified');res.cookie(sessionName,raw,{...cookieOptions,maxAge:until-now()});return res.redirect(303,'/staff/workspace');
   }catch(e){if(result?.tokens)void provider.revoke(result.tokens);diagnostic('oauth-callback',e?.status===503?'unavailable':'denied');return page(res,e?.status===503?'Identity verification temporarily unavailable. <a href="/login">Retry sign-in</a>.':'Staff sign-in could not be verified. <a href="/login">Try again</a>.',e?.status===503?503:403);}
  });
  router.get('/logout',(req,res)=>{const s=getSession(req);return s?page(res,'<form method="post" action="/staff/logout"><input type="hidden" name="csrf" value="'+s.csrf+'"><button>Sign out</button></form>'):res.redirect(303,'/login');});
  router.post('/logout',(req,res)=>{const s=getSession(req);if(!s||!sameOrigin(req)||!equal(req.body?.csrf,s.csrf))return page(res,'Request denied.',403);end(s);clear(res,sessionName);return res.redirect(303,'/login');});
 }
 function authorizePost(req,s){if(!sameOrigin(req)||!equal(req.headers['x-csrf-token'],s.csrf)||!equal(req.headers['x-abit-session'],s.ctx.sessionId))throw deny();}
 // Only successful, consented screen polls count as support activity.
 // OAuth sessions retain their original deadline. Never revive expired sessions.
 function renewActiveSupport(req,res,s){
  const time=now();
  if(s.remember||sessions.get(s.key)!==s||s.until<=time||s.checkedUntil<=time||
     s.until-time>SESSION_TTL-60000||s.until>=s.limit)return;
  const raw=readCookie(req,sessionName);
  if(!raw||hash(raw)!==s.key)return;
  s.until=Math.min(time+SESSION_TTL,s.limit);
  res.cookie(sessionName,raw,{...cookieOptions,maxAge:s.until-time});
 }
 return {install,authenticate,authorizePost,loginPassword,renewActiveSupport,close(){closed=true;clearInterval(timer);flows.clear();for(const s of [...sessions.values()]){if(s.remember&&rememberStore){sessions.delete(s.key);onEnded(s.ctx.sessionId);}else end(s);}}};
}
