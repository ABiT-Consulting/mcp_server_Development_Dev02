/**
 * Prototype native-desktop adapter for pinned MeshCentral 1.3.2.
 * Pixels and input travel through its authenticated native-agent KVM relay.
 * This never captures or controls the gateway machine's local desktop.
 */
import http from 'node:http';
import { randomBytes, randomUUID, createHash, timingSafeEqual } from 'node:crypto';
import { once } from 'node:events';
import express from 'express';
import { chromium } from 'playwright';
import { z } from 'zod';
import { createConsoleProxy } from './abit-console-proxy.mjs';

const mutations = new Set(['click', 'type', 'key', 'scroll']);
const desktopLocks = new Map();
const fail = (code, message, details) => Object.assign(new Error(message), { code, nativeSafe: true, ...(details ? { details } : {}) });
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const validDevice = value => typeof value === 'string' && /^node\/[^/]*\/[A-Za-z0-9@$._-]{1,128}$/.test(value);
const uuid = value => typeof value === 'string' && /^[0-9a-f-]{36}$/i.test(value);
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
function transport(baseUrl) {
  const url = new URL(baseUrl);
  if (url.username || url.password || url.search || url.hash || url.pathname !== '/console/') throw fail('INVALID_CONFIG', 'Use the configured MeshCentral console domain.');
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname))) throw fail('INVALID_CONFIG', 'Native desktop requires verified TLS or loopback HTTP.');
  return url.href;
}
async function locked(key, operation) {
  const prior = desktopLocks.get(key) || Promise.resolve();
  const pending = prior.catch(() => {}).then(operation);
  desktopLocks.set(key, pending);
  try { return await pending; } finally { if (desktopLocks.get(key) === pending) desktopLocks.delete(key); }
}

/** Mirrors the pinned console's group/device grants and desktop restrictions. */
export function desktopPermission({ identity, groups, node, manageAllDeviceGroups = false }) {
  if (!identity?._id || !node?._id || !Array.isArray(groups)) return { view: false, input: false, rights: 0 };
  const mesh = groups.find(item => item._id === node.meshid);
  let rights = manageAllDeviceGroups ? 0xffffffff : 0;
  const grants = [];
  if (mesh?.links?.[identity._id]) grants.push(mesh.links[identity._id].rights);
  for (const group of Object.keys(identity.links || {})) {
    if (!group.startsWith('ugrp/')) continue;
    if (mesh?.links?.[group]) grants.push(mesh.links[group].rights);
    if (node.links?.[group]) grants.push(node.links[group].rights);
  }
  if (node.links?.[identity._id]) grants.push(node.links[identity._id].rights);
  if (identity.links?.[node._id]) grants.push(identity.links[node._id].rights);
  for (const grant of grants) if (Number.isInteger(grant)) rights = (rights | grant) >>> 0;
  if (identity.removeRights !== undefined && identity.removeRights !== null) {
    if (rights === 0xffffffff) rights = [1,2,4,8,32,64,128,16384,32768,131072,262144,524288,1048576].reduce((a,b) => a+b, 0);
    rights |= identity.removeRights & (0x10000 | 0x100 | 0x200 | 0x400 | 0x400000 | 0x800000);
    rights &= ~(identity.removeRights & (8 | 16 | 32768 | 131072 | 64 | 262144));
    rights >>>= 0;
  }
  const admin = rights === 0xffffffff;
  const view = admin || (Boolean(rights & (8 | 256)) && !(rights & 65536));
  return { view, input: view && (admin || (Boolean(rights & 8) && !(rights & (256 | 4096)))), rights };
}

const namedKeys = {
  Enter:13, Tab:9, Escape:27, Backspace:8, Space:32, Delete:46, Insert:45,
  Home:36, End:35, PageUp:33, PageDown:34, ArrowLeft:37, ArrowUp:38, ArrowRight:39, ArrowDown:40,
  ...Object.fromEntries(Array.from({length:12}, (_,i) => ['F'+(i+1),112+i]))
};
export function nativeKeySequence(key) {
  if (typeof key !== 'string' || key.length > 64) throw fail('INVALID_KEY', 'Use a supported key or modifier combination.');
  const parts = key.split('+'), modifiers = { Control:17, Ctrl:17, Alt:18, Shift:16, Meta:91 };
  const codes = [];
  for (const part of parts.slice(0,-1)) {
    if (!modifiers[part] || codes.some(value => value.code === modifiers[part])) throw fail('INVALID_KEY', 'Use distinct Control, Alt, Shift or Meta modifiers.');
    codes.push({ code: modifiers[part], extended: part === 'Meta' });
  }
  const last = parts.at(-1);
  const code = namedKeys[last] ?? (/^[A-Za-z0-9]$/.test(last) ? last.toUpperCase().charCodeAt(0) : undefined);
  if (!code || parts.length > 5) throw fail('INVALID_KEY', 'Use a supported named key or letter.');
  codes.push({code,extended:['Delete','Insert','Home','End','PageUp','PageDown','ArrowLeft','ArrowUp','ArrowRight','ArrowDown'].includes(last)});
  return [...codes.map(value => [1,value.code,value.extended]), ...[...codes].reverse().map(value => [2,value.code,value.extended])];
}

function checkInput(input, frame) {
  if (input.action === 'click' || input.action === 'scroll') {
    if (![input.x,input.y].every(Number.isInteger) || input.x < 0 || input.y < 0 || input.x >= frame.width || input.y >= frame.height) throw fail('INVALID_COORDINATE', 'Coordinates must be inside the returned desktop frame.');
  }
  if (input.action === 'click' && (!['left','middle','right'].includes(input.button || 'left') || ![1,2].includes(input.count || 1))) throw fail('INVALID_INPUT', 'Use a supported mouse button and click count.');
  if (input.action === 'type' && (typeof input.text !== 'string' || !input.text.length || input.text.length > 2000 || input.text.includes('\0'))) throw fail('INVALID_INPUT', 'Type between 1 and 2000 characters without NUL.');
  if (input.action === 'key') nativeKeySequence(input.key);
  if (input.action === 'scroll' && (!Number.isInteger(input.delta) || !input.delta || Math.abs(input.delta) > 1200)) throw fail('INVALID_INPUT', 'Use a nonzero vertical scroll delta between -1200 and 1200.');
}


/** Whitelist the native agent's OS-session inventory before returning it to MCP. */
export function normalizeNativeSessions(value) {
  if (!value || typeof value !== 'object') throw fail('DESKTOP_SESSION_PROTOCOL','The native agent did not return a session inventory.');
  const entries=Object.values(value);
  if(entries.length>128)throw fail('DESKTOP_SESSION_PROTOCOL','The native session inventory exceeds its limit.');
  const sessions=[],seen=new Set();
  const field=value=>typeof value==='string'&&value.length<=256&&!/[\x00-\x1f\x7f]/.test(value)?value:'';
  for(const item of entries){
    if(!item||typeof item!=='object')continue;
    const raw=item.SessionId;
    if(!(Number.isInteger(raw)||(typeof raw==='string'&&/^\d{1,10}$/.test(raw))))continue;
    const id=Number(raw);
    if(id<1||id>2147483647)continue;
    if(seen.has(id))throw fail('DESKTOP_SESSION_PROTOCOL','The native session inventory is ambiguous.');
    seen.add(id);
    sessions.push({kind:'windows-session',osSessionId:id,username:field(item.Username),domain:field(item.Domain),station:field(item.StationName),state:field(item.State)});
  }
  return sessions.sort((a,b)=>a.osSessionId-b.osSessionId);
}
export function selectNativeSession(sessions,id,expected) {
  if(id===undefined)throw fail('DESKTOP_SESSION_SELECTION_REQUIRED','Select an observed Windows OS session with os_session_id; no console or user is selected automatically.',{sessions});
  if(!Number.isInteger(id)||id<1||id>2147483647)throw fail('INVALID_OS_SESSION','Use an OS session ID from the selected device session inventory.');
  const session=sessions.find(item=>item.osSessionId===id);
  if(!session)throw fail('DESKTOP_SESSION_UNAVAILABLE','The selected Windows desktop is not in the current session inventory. This does not mean the AR agent is offline. Authorized command and file operations can be checked independently; list sessions again before opening a desktop.',{sessions,desktopAvailability:'session-not-observed'});
  if(!['Active','Connected'].includes(session.state))throw fail('DESKTOP_SESSION_INACTIVE','Windows reports that the selected desktop is not active or connected. The AR agent may still be online; use authorized command/file operations when a desktop is not required. Recheck the same session after Windows makes it interactive.',{session,desktopAvailability:'inactive-session'});
  if(expected&&(session.osSessionId!==expected.osSessionId||session.username!==expected.username||session.domain!==expected.domain))throw fail('DESKTOP_SESSION_CHANGED','The selected Windows OS session now belongs to a different user. Read the inventory and open it explicitly again.');
  return Object.freeze({...session});
}

/** Preserve DOM WebSocket number-to-text coercion through Playwright routing.
 * The pinned Mesh redirect sends its numeric protocol enum. Playwright 1.66
 * would encode that number as zero-filled binary; binary data must stay intact.
 */
export function installNativeSocketCoercion(Socket = globalThis.WebSocket) {
  const send = Socket.prototype.send;
  Socket.prototype.send = function(value) {
    return send.call(this, typeof value === 'number' ? String(value) : value);
  };
}

/** Browser implementation is replaceable only by trusted in-process tests. */
export async function createNativeConsoleDriver({ meshBaseUrl, tlsCa, ctx, deviceId, osSessionId, listOnly = false, timeoutMs = 20000 }) {
  const baseUrl = transport(meshBaseUrl);
  let browser, context, page, proxy, origin, closed = false, stage = 'proxy';
  const secret = randomBytes(32).toString('hex');
  const app = express();
  const server = http.createServer(app);
  const cookieName = 'abit_native_private';
  const diagnostics={upgrades:[],failedRequests:0,pageErrors:[]};
  const authenticated = req => {
    const value = String(req.headers.cookie || '').split(';').map(v => v.trim()).find(v => v.startsWith(cookieName+'='))?.slice(cookieName.length+1) || '';
    return value.length === secret.length && timingSafeEqual(Buffer.from(value),Buffer.from(secret)) ? ctx : null;
  };
  app.use((req,res,next) => proxy ? proxy.middleware(req,res,next) : res.sendStatus(503));
  app.use((_req,res) => res.sendStatus(404));
  server.on('upgrade', (req,socket,head) => { if(diagnostics.upgrades.length<10)diagnostics.upgrades.push({authenticated:Boolean(authenticated(req)),originMatches:req.headers.origin===origin}); if (proxy) proxy.upgrade(req,socket,head).then(handled => { if (!handled) socket.destroy(); }).catch(() => socket.destroy()); else socket.destroy(); });
  const close = async () => {
    if (closed) return; closed = true;
    await context?.close().catch(() => {});
    await browser?.close().catch(() => {});
    proxy?.close();
    server.closeAllConnections();
    if (server.listening) await new Promise(resolve => server.close(resolve));
  };
  try {
    server.listen(0,'127.0.0.1');
    await once(server,'listening');
    origin = 'http://127.0.0.1:'+server.address().port;
    proxy = createConsoleProxy({publicUrl:origin,meshBaseUrl:baseUrl,tlsCa,authenticate:async req => authenticated(req)});
    stage='browser';
    try { browser = await chromium.launch({headless:true}); }
    catch { throw fail('DESKTOP_BROWSER_UNAVAILABLE','The pinned gateway Chromium runtime is not available.'); }
    context = await browser.newContext({viewport:{width:1600,height:1200},acceptDownloads:false,serviceWorkers:'block'});
    await context.addCookies([{name:cookieName,value:secret,url:origin,httpOnly:true,sameSite:'Strict'}]);
    await context.route('**/*', route => {
      const target = new URL(route.request().url());
      return target.origin === origin && target.pathname.startsWith('/console/') ? route.continue() : route.abort();
    });
    await context.routeWebSocket('**/*', route => {
      const target = new URL(route.url());
      if (target.host === new URL(origin).host && target.protocol === 'ws:' && target.pathname.startsWith('/console/')) route.connectToServer();
      else route.close({code:1008,reason:'External socket blocked'});
    });
    page = await context.newPage();
    page.setDefaultTimeout(timeoutMs);
    page.on('requestfailed',()=>{diagnostics.failedRequests++;});
    page.on('pageerror',error=>{if(diagnostics.pageErrors.length<5){const match=/^([A-Za-z_$][\w$]*) is not defined$/.exec(error.message);diagnostics.pageErrors.push({type:error.name,undefinedSymbol:match?.[1]||null});}});
    page.on('popup', popup => popup.close().catch(() => {}));
    page.on('dialog', dialog => dialog.dismiss().catch(() => {}));
    stage='navigation';
    const navigation=await page.goto(origin+'/console/?viewmode=11&node='+encodeURIComponent(deviceId.split('/')[2]),{waitUntil:'domcontentloaded',timeout:timeoutMs});
    if(navigation?.status()!==200)throw fail('DESKTOP_CONSOLE_UNAVAILABLE','The authenticated native console did not return its dashboard.',{stage,httpStatus:navigation?.status()||0});
    stage='inventory';
    await page.waitForFunction(id => window.currentNode?._id === id && window.userinfo?._id && typeof window.CreateAgentRemoteDesktop === 'function', deviceId, {timeout:timeoutMs});
    const actualUser = await page.evaluate(() => window.userinfo?._id);
    if (actualUser !== ctx.userId) throw fail('IDENTITY_MISMATCH','The native console belongs to a different account.');
    await page.evaluate(installNativeSocketCoercion);
    await page.evaluate(() => {
      window.attemptWebRTC = false;
      Object.assign(window.desktopsettings,{autolock:false,autoclipboard:false,rdpautoclipboard:false,remotekeymap:false});
      window.__abitNative = {frames:0};
      const original = window.CreateAgentRemoteDesktop;
      window.CreateAgentRemoteDesktop = function(...args) {
        const module = original(...args);
        if (args[0] === 'Desk') {
          const before = module.onPreDrawImage;
          module.onPreDrawImage = function() {
            before?.();
            queueMicrotask(() => { window.__abitNative.frames++; });
          };
          module.stopInput = true;
        }
        return module;
      };
      document.getElementById('DeskControl').checked = false;
    });

    let selectedSession=null;
    const querySessions=async()=>{
      const raw=await page.evaluate(({deviceId,userId,timeoutMs})=>new Promise((resolve,reject)=>{
        const endpoint=new URL('control.ashx',location.href);endpoint.protocol='ws:';endpoint.search='';
        const ws=new WebSocket(endpoint),tag=crypto.randomUUID();
        let identity,inventory,finished=false;
        const done=error=>{if(finished)return;finished=true;clearTimeout(timer);ws.close();error?reject(new Error(error)):resolve(inventory);};
        const complete=()=>{if(identity!==undefined&&identity!==userId)return done('identity-mismatch');if(identity===userId&&inventory!==undefined)done();};
        const timer=setTimeout(()=>done('session-timeout'),Math.min(timeoutMs,10000));
        ws.onopen=()=>ws.send(JSON.stringify({action:'msg',type:'userSessions',nodeid:deviceId,tag}));
        ws.onerror=()=>done('session-disconnected');
        ws.onclose=()=>{if(!finished)done('session-disconnected');};
        ws.onmessage=event=>{
          if(typeof event.data!=='string'||event.data.length>4*1024*1024)return done('session-protocol');
          let data;try{data=JSON.parse(event.data);}catch{return;}
          if(data.action==='userinfo')identity=data.userinfo?._id??null;
          if(data.action==='msg'&&data.type==='userSessions'&&data.nodeid===deviceId&&data.tag===tag)inventory=data.data;
          complete();
        };
      }),{deviceId,userId:ctx.userId,timeoutMs}).catch(()=>{throw fail('DESKTOP_SESSION_UNAVAILABLE','The authorized native session inventory could not be verified.');});
      return normalizeNativeSessions(raw);
    };
    const permissions = async () => {
      // A fresh authenticated control socket returns authoritative current user,
      // full node links and group links. It is never sent to the MCP caller.
      const value = await page.evaluate(({deviceId,timeoutMs}) => new Promise((resolve,reject) => {
        const endpoint = new URL('control.ashx',location.href); endpoint.protocol = 'ws:'; endpoint.search = '';
        const ws = new WebSocket(endpoint), pending = crypto.randomUUID();
        let identity, groups, node, serverInfo, finished = false;
        const done = (error) => { if (finished) return; finished=true; clearTimeout(timer); ws.close(); error ? reject(new Error(error)) : resolve({identity,groups,node,manageAllDeviceGroups:Boolean(serverInfo?.manageAllDeviceGroups)}); };
        const complete = () => { if (identity && groups && node !== undefined && serverInfo) done(); };
        const timer = setTimeout(() => done('permission-timeout'),Math.min(timeoutMs,10000));
        ws.onopen = () => {
          ws.send(JSON.stringify({action:'meshes',tag:pending+'m',responseid:pending+'m'}));
          ws.send(JSON.stringify({action:'nodes',id:deviceId,responseid:pending+'n'}));
        };
        ws.onerror = () => done('permission-disconnected');
        ws.onclose = () => { if (!finished) done('permission-disconnected'); };
        ws.onmessage = event => {
          if (typeof event.data !== 'string' || event.data.length > 4*1024*1024) return done('permission-protocol');
          let data; try { data=JSON.parse(event.data); } catch { return; }
          if (data.action === 'userinfo') identity=data.userinfo;
          if (data.action === 'serverinfo') serverInfo=data.serverinfo;
          if ((data.responseid??data.tag) === pending+'m') groups=Array.isArray(data.meshes)?data.meshes:[];
          if (data.responseid === pending+'n') {
            node=null;
            for (const [meshid,entries] of Object.entries(data.nodes||{})) for (const item of entries) if(item._id===deviceId) node={...item,meshid};
          }
          complete();
        };
      }),{deviceId,timeoutMs}).catch(() => { throw fail('DESKTOP_AUTH_UNAVAILABLE','Current native desktop permission could not be verified.'); });
      if(value.identity?._id!==ctx.userId) throw fail('IDENTITY_MISMATCH','The native console belongs to a different account.');
      if(!value.node || !(value.node.conn & 1)) throw fail('DEVICE_DENIED','The selected native desktop is unavailable or access was revoked.');
      const permission=desktopPermission(value);
      const globalInputDisabled=await page.evaluate(() => Boolean(window.features2 & 0x2000));
      if(selectedSession?.kind==='windows-session')selectedSession=selectNativeSession(await querySessions(),selectedSession.osSessionId,selectedSession);
      return {...permission,input:permission.input&&!globalInputDisabled};
    };
    stage='permissions';
    const initialPermission = await permissions();
    if (!initialPermission.view) throw fail('DESKTOP_DENIED','This account does not have remote desktop permission.');
    const windowsTarget=await page.evaluate(()=>Boolean(window.isWindowsNode(window.currentNode)));
    const sessions=windowsTarget?await querySessions():[{kind:'console',osSessionId:null,username:'',domain:'',station:'console',state:'Available'}];
    if(listOnly)return {permissions,sessions,sessionKind:windowsTarget?'windows-session':'console',close};
    if(windowsTarget)selectedSession=selectNativeSession(sessions,osSessionId);
    else {if(osSessionId!==undefined)throw fail('INVALID_OS_SESSION','This native target exposes its console, not Windows OS session IDs.');selectedSession=Object.freeze(sessions[0]);}
    stage='connect';
    const button = page.locator('#connectbutton1');
    await button.waitFor({state:'visible',timeout:timeoutMs});
    if (!await button.isEnabled()) throw fail('DESKTOP_UNAVAILABLE','The native agent has no available desktop connection.');
    // Use the authenticated agent inventory's exact Windows session. Never
    // bypass its chooser with Shift or silently fall back to another desktop.
    if(windowsTarget)await page.evaluate(id=>window.connectDesktop(null,1,id),selectedSession.osSessionId);
    else await button.click();
    if(windowsTarget&&!await page.evaluate(id=>window.desktop?.options?.tsid===id,selectedSession.osSessionId))throw fail('DESKTOP_SESSION_CHANGED','The native console did not bind the selected OS session.');
    stage='frames';
    try {
      await page.waitForFunction(() => window.desktop?.State===3 && window.desktop?.contype===1 && window.__abitNative?.frames>0,undefined,{timeout:timeoutMs});
    } catch {
      const evidence=await page.evaluate(() => {
        const message=document.getElementById('p11DeskConsoleMsg')?.textContent||'';
        const consoleStatus=/Unable to capture display/i.test(message)?'capture-failed':/Waiting for user/i.test(message)?'waiting-consent':/Denied/i.test(message)?'denied':'none';
        return {state:window.desktop?.State??0,receivedFrames:window.__abitNative?.frames??0,consoleStatus};
      }).catch(() => ({state:0,receivedFrames:0,consoleStatus:'none'}));
      throw fail(evidence.consoleStatus==='waiting-consent'?'DESKTOP_CONSENT_REQUIRED':'DESKTOP_FRAME_UNAVAILABLE','No native desktop image was received. This is a desktop-capture failure, not proof that the AR agent is offline. Check authorized command/file connectivity independently; do not switch to another user or auto-retry input.',evidence);
    }
    const capture = async () => {
      if(selectedSession.kind==='windows-session')selectedSession=selectNativeSession(await querySessions(),selectedSession.osSessionId,selectedSession);
      const image=await page.evaluate(expectedSessionId => {
        const canvas=document.getElementById('Desk');
        if(expectedSessionId!==null&&window.desktop?.options?.tsid!==expectedSessionId)return null;
        if(window.desktop?.State!==3||window.desktop?.contype!==1||!window.__abitNative?.frames) return null;
        if(!canvas?.width||!canvas?.height||canvas.width>8192||canvas.height>8192||canvas.width*canvas.height>16777216) return {tooLarge:true};
        return {width:canvas.width,height:canvas.height,data:canvas.toDataURL('image/jpeg',0.75).split(',')[1]};
      },selectedSession.osSessionId);
      if(!image)throw fail('DESKTOP_DISCONNECTED','The native desktop stream disconnected, not necessarily the server agent. List sessions again and explicitly open the intended interactive desktop; do not replay input.');
      if(image.tooLarge)throw fail('DESKTOP_IMAGE_LIMIT','Native desktop dimensions exceed the capture limit.');
      const data=Buffer.from(image.data,'base64');
      if(!data.length||data.length>2*1024*1024)throw fail('DESKTOP_IMAGE_LIMIT','The native desktop image exceeds the 2 MiB capture limit.');
      return {width:image.width,height:image.height,mimeType:'image/jpeg',data,sha256:digest(data)};
    };
    const send = async input => {
      if(selectedSession.kind==='windows-session')selectedSession=selectNativeSession(await querySessions(),selectedSession.osSessionId,selectedSession);
      const sequence=input.action==='key'?nativeKeySequence(input.key):undefined;
      await page.evaluate(({input,sequence,osSessionId}) => {
        const desktop=window.desktop,canvas=document.getElementById('Desk');
        if(desktop?.State!==3||desktop?.contype!==1||!canvas)throw new Error('desktop-disconnected');
        if(osSessionId!==null&&desktop.options?.tsid!==osSessionId)throw new Error('desktop-session-changed');
        const rights=window.GetNodeRights(window.currentNode)>>>0;
        if((window.features2&0x2000)||(!(rights===0xffffffff)&&(!(rights&8)||(rights&(256|4096|65536)))))throw new Error('desktop-input-denied');
        const module=desktop.m;
        if(input.action==='type')module.SendStringUnicode(input.text);
        else if(input.action==='key')module.SendKeyMsgKC(sequence);
        else {
          const offsets=module.GetPositionOfControl(canvas);
          const event={pageX:offsets[0]+input.x*canvas.clientWidth/canvas.width,pageY:offsets[1]+input.y*canvas.clientHeight/canvas.height,button:({left:0,middle:1,right:2})[input.button||'left']};
          if(input.action==='scroll')module.SendMouseMsg(module.KeyAction.SCROLL,{...event,detail:input.delta/120});
          else for(let i=0;i<(input.count||1);i++){module.SendMouseMsg(module.KeyAction.DOWN,event);module.SendMouseMsg(module.KeyAction.UP,event);}
        }
      },{input,sequence,osSessionId:selectedSession.osSessionId});
    };
    return {permissions,capture,send,close,get osSession(){return selectedSession;}};
  } catch(error) {
    const readiness=page?await page.evaluate(id=>({dashboard:Boolean(document.getElementById('Desk')),loginForm:Boolean(document.querySelector('form[action$="login"]')),userLoaded:Boolean(window.userinfo?._id),deviceLoaded:window.currentNode?._id===id,controlState:window.meshserver?.State??null,kvmFactory:typeof window.CreateAgentRemoteDesktop==='function'}),deviceId).catch(()=>null):null;
    await close();
    if(error.nativeSafe)throw error;
    throw fail('DESKTOP_CONSOLE_UNAVAILABLE','The authenticated native console could not be opened.',{stage,readiness,...diagnostics});
  }
}

export class NativeDesktopBridge {
  #sessions=new Map();
  constructor({service,meshBaseUrl,tlsCa,driverFactory=createNativeConsoleDriver,timeoutMs=20000,idleMs=300000,frameMaxAgeMs=30000,maxSessions=4,clock=Date.now}) {
    if(typeof service?.permittedDevice!=='function')throw fail('INVALID_CONFIG','Native desktop requires the live per-user device authorizer.');
    this.service=service;this.meshBaseUrl=transport(meshBaseUrl);this.tlsCa=tlsCa;this.driverFactory=driverFactory;
    this.timeoutMs=timeoutMs;this.idleMs=idleMs;this.frameMaxAgeMs=frameMaxAgeMs;this.maxSessions=maxSessions;this.clock=clock;
  }
  async #authorize(ctx,deviceId) {
    if(!ctx?.userId||typeof ctx.meshCookie!=='string'||!ctx.meshCookie||!validDevice(deviceId))throw fail('INVALID_DEVICE','Select an explicit authorized native device.');
    try {
      return await this.service.permittedDevice(ctx,deviceId,async(_client,device)=>{
        if(!(device.conn&1))throw fail('DEVICE_OFFLINE','The selected native agent is offline.');
        if(!(device.agent?.caps&1))throw fail('DESKTOP_UNAVAILABLE','The native agent has not advertised desktop support.');
      });
    } catch(error) {
      if(error.nativeSafe)throw error;
      throw fail(['DEVICE_DENIED','IDENTITY_MISMATCH','AUTH_FAILED','DEVICE_OFFLINE'].includes(error.code)?error.code:'DESKTOP_AUTH_UNAVAILABLE','Current device identity and permission could not be verified.');
    }
  }
  #touch(session) {
    clearTimeout(session.timer);
    session.timer=setTimeout(()=>{this.#drop(session).catch(()=>{});},this.idleMs);
    session.timer.unref?.();
  }
  async #drop(session) {
    this.#sessions.delete(session.id);clearTimeout(session.timer);session.frame=null;await session.driver.close();
  }
  async #frame(session) {
    const image=await session.driver.capture();
    if(!Buffer.isBuffer(image.data)||!image.data.length||image.data.length>2*1024*1024||!Number.isInteger(image.width)||!Number.isInteger(image.height)||image.width<1||image.height<1||image.width>8192||image.height>8192||image.width*image.height>16777216)throw fail('DESKTOP_IMAGE_LIMIT','The native desktop returned an invalid image.');
    const frame={id:randomUUID(),width:image.width,height:image.height,sha256:digest(image.data),capturedAt:this.clock()};
    session.frame=frame;this.#touch(session);
    return {sessionId:session.id,deviceId:session.deviceId,osSession:{...session.driver.osSession},frameId:frame.id,width:frame.width,height:frame.height,viewOnly:session.viewOnly,screenshot:{mimeType:'image/jpeg',data:image.data.toString('base64')}};
  }
  async action(ctx,input) {
    if(!input||!validDevice(input.device_id))throw fail('INVALID_DEVICE','Select an explicit deviceId from list_devices.');
    if(!['list_sessions','open','snapshot','close',...mutations].includes(input.action))throw fail('INVALID_ACTION','Use a supported native desktop action.');
    if(input.os_session_id!==undefined&&(!Number.isInteger(input.os_session_id)||input.os_session_id<1||input.os_session_id>2147483647))throw fail('INVALID_OS_SESSION','Use an OS session ID from the selected device inventory.');
    return locked(this.meshBaseUrl+input.device_id,async()=>{
      if(input.action==='list_sessions'){
        await this.#authorize(ctx,input.device_id);
        let driver;
        try{
          driver=await this.driverFactory({meshBaseUrl:this.meshBaseUrl,tlsCa:this.tlsCa,ctx,deviceId:input.device_id,listOnly:true,timeoutMs:this.timeoutMs});
          const permission=await driver.permissions();
          if(!permission.view)throw fail('DESKTOP_DENIED','This account does not have native desktop permission.');
          if(!Array.isArray(driver.sessions))throw fail('DESKTOP_SESSION_PROTOCOL','No verified native session inventory was returned.');
          const eligible=driver.sessions.filter(item=>item.kind==='windows-session'?['Active','Connected'].includes(item.state):item.state==='Available');
          return {deviceId:input.device_id,agentOnline:true,desktopAvailability:eligible.length?'interactive-session-observed':'no-interactive-session-observed',eligibleSessionCount:eligible.length,sessionKind:driver.sessionKind,sessions:driver.sessions,selectionRequired:driver.sessionKind==='windows-session',observedAt:this.clock()};
        }catch(error){if(error.nativeSafe)throw error;throw fail('DESKTOP_SESSION_UNAVAILABLE','The authorized native session inventory could not be read.');}
        finally{await driver?.close();}
      }
      if(input.action==='open'){
        await this.#authorize(ctx,input.device_id);
        if(this.#sessions.size>=this.maxSessions)throw fail('DESKTOP_SESSION_LIMIT','Close an existing native desktop session first.');
        // The pinned Windows MeshAgent caches one KVM stream per process.
        // Distinct OS-session viewers may otherwise receive the first viewer's
        // desktop even though the browser reports the newly requested TSID.
        // Enforce this under the existing device-wide lock, before opening a
        // second native relay. This is a gateway guard, not an OS stream attestation.
        const conflictingSession=[...this.#sessions.values()].some(session=>
          session.deviceId===input.device_id &&
          session.osSession.kind==='windows-session' &&
          session.osSession.osSessionId!==input.os_session_id);
        if(conflictingSession)throw fail('DESKTOP_SESSION_CONFLICT','Close the other Windows desktop session on this device before selecting a different OS session.');

        let driver;
        try { driver=await this.driverFactory({meshBaseUrl:this.meshBaseUrl,tlsCa:this.tlsCa,ctx,deviceId:input.device_id,osSessionId:input.os_session_id,timeoutMs:this.timeoutMs}); }
        catch(error) { if(error.nativeSafe)throw error;throw fail('DESKTOP_CONSOLE_UNAVAILABLE','The authenticated native console could not be opened.'); }
        if(!driver.osSession||!['windows-session','console'].includes(driver.osSession.kind)||(driver.osSession.kind==='windows-session'&&driver.osSession.osSessionId!==input.os_session_id)){await driver.close();throw fail('DESKTOP_SESSION_SELECTION_REQUIRED','Open an explicitly selected, verified OS session.');}
        const session={id:randomUUID(),ownerId:ctx.userId,deviceId:input.device_id,osSession:{...driver.osSession},driver,viewOnly:input.view_only!==false,frame:null};
        this.#sessions.set(session.id,session);
        try{
          const permission=await driver.permissions();
          if(!permission.view)throw fail('DESKTOP_DENIED','This account does not have remote desktop permission.');
          session.viewOnly=session.viewOnly||!permission.input;
          return await this.#frame(session);
        }catch(error){await this.#drop(session);if(error.nativeSafe)throw error;throw fail('DESKTOP_CONSOLE_UNAVAILABLE','The authenticated native console could not be opened.');}
      }
      if(!uuid(input.session_id))throw fail('DESKTOP_SESSION_REQUIRED','Use the sessionId returned by open.');
      const session=this.#sessions.get(input.session_id);
      if(!session||session.ownerId!==ctx?.userId||session.deviceId!==input.device_id)throw fail('DESKTOP_SESSION_DENIED','This native desktop session does not belong to the selected account and device.');
      if(input.os_session_id!==undefined&&input.os_session_id!==session.osSession.osSessionId)throw fail('DESKTOP_SESSION_MISMATCH','This desktop session is bound to a different OS session.');
      if(input.action==='close'){await this.#drop(session);return {sessionId:session.id,deviceId:session.deviceId,closed:true};}
      try{
        await this.#authorize(ctx,input.device_id);
        const permission=await session.driver.permissions();
        if(!permission.view)throw fail('DESKTOP_DENIED','Native desktop access was revoked.');
        if(input.action==='snapshot')return await this.#frame(session);
        if(session.viewOnly||!permission.input)throw fail('DESKTOP_INPUT_DENIED','This native desktop session is view only or lacks input permission.');
        const frame=session.frame;
        if(!frame||frame.id!==input.frame_id||this.clock()-frame.capturedAt>this.frameMaxAgeMs)throw fail('DESKTOP_FRAME_STALE','Read a fresh desktop snapshot and use its exact frameId.');
        checkInput(input,frame);
        const current=await session.driver.capture();
        if(current.width!==frame.width||current.height!==frame.height||digest(current.data)!==frame.sha256){session.frame=null;throw fail('DESKTOP_FRAME_STALE','The native screen changed. Read a fresh snapshot before input.');}
        // Consume the grounding frame before dispatch. A timeout/disconnect never
        // replays a click or text; obtain a new session/frame and inspect outcome.
        session.frame=null;
        try{await session.driver.send(input);}
        catch(error){await this.#drop(session);if(error.nativeSafe&&['DESKTOP_SESSION_CHANGED','DESKTOP_SESSION_UNAVAILABLE','DESKTOP_SESSION_INACTIVE'].includes(error.code))throw error;throw fail('OUTCOME_UNKNOWN','Native input may have been sent. Inspect the device before retrying.');}
        await delay(100);
        try{return {...await this.#frame(session),inputStatus:'sent',effectVerified:false};}
        catch{await this.#drop(session);throw fail('OUTCOME_UNKNOWN','Native input was sent but its resulting screen could not be read. Inspect the device before retrying.');}
      }catch(error){
        if(['DEVICE_DENIED','IDENTITY_MISMATCH','AUTH_FAILED','DESKTOP_DENIED','DESKTOP_AUTH_UNAVAILABLE','DEVICE_OFFLINE','DESKTOP_DISCONNECTED','DESKTOP_SESSION_CHANGED','DESKTOP_SESSION_UNAVAILABLE','DESKTOP_SESSION_INACTIVE'].includes(error.code))await this.#drop(session);
        if(error.nativeSafe)throw error;
        throw fail('DESKTOP_OPERATION_FAILED','The native desktop operation could not be completed.');
      }
    });
  }
  async closeOwner(userId){
    if(typeof userId!=='string'||!userId)return 0;
    const sessions=[...this.#sessions.values()].filter(session=>session.ownerId===userId);
    await Promise.allSettled(sessions.map(session=>this.#drop(session)));
    return sessions.length;
  }
  async close(){await Promise.allSettled([...this.#sessions.values()].map(session=>this.#drop(session)));}
  register({register,ctx,device}){
    register('native_desktop_action','Prototype: operate the selected device through its authenticated native-agent desktop. List OS sessions first and supply the observed os_session_id when opening a Windows target. No other user is selected automatically. Open is view-only by default. Read the returned image; input requires that exact account/device/session/frame, unchanged pixels and a fresh frame. Input receipt means sent, not verified success. An online agent is independent of the Windows desktop: use list_devices and separately authorized command/file functions if desktop capture is unavailable. List sessions before attempting another desktop open; never reconnect another user or replay input. No local gateway desktop fallback.',{
      device_id:device,action:z.enum(['list_sessions','open','snapshot','click','type','key','scroll','close']),
      os_session_id:z.number().int().min(1).max(2147483647).optional(),
      session_id:z.string().uuid().optional(),frame_id:z.string().uuid().optional(),view_only:z.boolean().default(true),
      x:z.number().int().min(0).max(8191).optional(),y:z.number().int().min(0).max(8191).optional(),
      button:z.enum(['left','middle','right']).optional(),count:z.number().int().min(1).max(2).optional(),
      text:z.string().min(1).max(2000).optional(),key:z.string().max(64).optional(),delta:z.number().int().min(-1200).max(1200).optional()
    },false,async input=>{
      const result=await this.action(ctx,input),screenshot=result.screenshot;
      if(!screenshot)return result;
      delete result.screenshot;
      return {__mcpContent:[{type:'text',text:JSON.stringify(result)},{type:'image',...screenshot}]};
    });
  }
}
