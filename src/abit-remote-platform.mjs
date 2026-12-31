import {createWhatsAppDev} from './abit-whatsapp-dev.mjs';
import {createConsolePolling} from './abit-console-poll.mjs';
import express from 'express';
import http from 'node:http';
import {mkdirSync,readFileSync,writeFileSync,existsSync,unlinkSync,lstatSync,realpathSync,openSync,closeSync,fstatSync,writeSync,constants} from 'node:fs';
import {createHash} from 'node:crypto';
import path from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {StreamableHTTPServerTransport} from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import {createRemoteAuth} from './abit-remote-auth.mjs';
import {createErpStaffProvider,createErpStaffSessions} from './abit-erp-staff-auth.mjs';
import {MeshClient} from './abit-mesh-client.mjs';
import {RemoteJobStore} from './abit-remote-jobs.mjs';
import {RemoteService,publicError} from './abit-remote-service.mjs';
import {createDeviceMcp,PLATFORM_VERSION} from './abit-remote-mcp.mjs';
import {createConsoleProxy} from './abit-console-proxy.mjs';
import {createAgentProxy} from './abit-agent-proxy.mjs';
import {BrowserBridge} from './abit-browser-bridge.mjs';
import {NativeDesktopBridge} from './abit-native-desktop.mjs';
import {AttendedRegistry,installAttended} from './abit-attended-support.mjs';
import {ensurePrivateDirectory} from './abit-private-runtime.mjs';
import {renderDeviceConnect} from './abit-remote-connect.mjs';
import {REMOTE_BRAND} from './abit-remote-brand.mjs';
import activityStore from './abit-company-activity.cjs';
import companyInventory from './abit-company-inventory.cjs';
import {isAdNativeIdentity,validateAdConfiguration} from './abit-ad-profile.mjs';
import {loadDevicePairingRelease,WINDOWS_NODE_ARCHIVE} from './abit-device-pairing-release.mjs';

const sourceDirectory=path.dirname(fileURLToPath(import.meta.url));
function validatePublicUrl(value){
  const url=new URL(value);
  if(url.username||url.password||url.search||url.hash||url.pathname!=='/')throw new Error('publicUrl must be a bare origin without credentials');
  if(url.protocol!=='https:'&&!(url.protocol==='http:'&&['localhost','127.0.0.1','[::1]'].includes(url.hostname)))throw new Error('Public deployments require HTTPS');
  return url.origin;
}
function acquireLock(directory){
  const lock=path.join(directory,'gateway.lock');
  if(existsSync(lock)){
    let pid=0;try{pid=Number(JSON.parse(readFileSync(lock,'utf8')).pid);}catch{throw new Error('Invalid runtime lock; inspect it before starting');}
    if(pid>0){try{process.kill(pid,0);throw Object.assign(new Error('Another gateway owns this private runtime'),{code:'RUNTIME_BUSY'});}catch(error){if(error.code!=='ESRCH')throw error;}}
    unlinkSync(lock);
  }
  writeFileSync(lock,JSON.stringify({pid:process.pid,createdAt:new Date().toISOString()}),{flag:'wx',mode:0o600});
  return ()=>{try{const value=JSON.parse(readFileSync(lock,'utf8'));if(value.pid===process.pid)unlinkSync(lock);}catch{}};
}
export function adOptionsFromEnvironment(environment={}){
  const configured=Object.keys(environment).some(name=>name.startsWith('ABIT_AD_')&&environment[name]!==undefined);
  if(!configured)return {ad:undefined,adGoogleMigration:false};
  if(environment.ABIT_AD_ENABLED!=='1')throw new Error('AD configuration requires ABIT_AD_ENABLED=1');
  if(environment.ABIT_AD_GOOGLE_MIGRATION!==undefined&&!['0','1'].includes(environment.ABIT_AD_GOOGLE_MIGRATION))throw new Error('Invalid ABIT_AD_GOOGLE_MIGRATION');
  const ad=validateAdConfiguration({
    realm:environment.ABIT_AD_REALM,upnSuffix:environment.ABIT_AD_UPN_SUFFIX,
    dcHostname:environment.ABIT_AD_DC_HOSTNAME,searchBase:environment.ABIT_AD_SEARCH_BASE,
    domainSid:environment.ABIT_AD_DOMAIN_SID,netbiosDomain:environment.ABIT_AD_NETBIOS_DOMAIN,
    requiredGroupSids:(environment.ABIT_AD_REQUIRED_GROUP_SIDS||'').split(',').map(value=>value.trim()).filter(Boolean)
  });
  return {ad,adGoogleMigration:environment.ABIT_AD_GOOGLE_MIGRATION==='1'};
}
function staffLogoutForm(csrf,allowSwitch=false){
  if(!/^[A-Za-z0-9_-]{43}$/.test(csrf))throw new Error('Invalid staff form token');
  return `<form method="post" action="/staff/logout" style="display:inline">
    <input type="hidden" name="csrf" value="${csrf}">
    ${allowSwitch?'<button class="signout" type="submit">Switch / add account</button>':''}
    <button class="signout" type="submit">Sign out</button>
  </form>`;
}
export function staffWorkspace(email,download,view,jobs,csrf,inventory=null){
  // Share the server dashboard styles without loading the server API client into an ERP session.
  const shell=readFileSync(path.join(sourceDirectory,'abit-remote-ui.html'),'utf8');
  const head=shell.slice(0,shell.indexOf('</head>')).replace('<script src="/assets/app.js" defer></script>','');
  if(!head.includes('</style>')||head.includes('<script'))throw new Error('Invalid workspace template');
  // Use only presentation fragments. The inventory client and server actions require a separate identity.
  const icon = marker => {
    const line = shell.split('\n').find(line => line.includes(marker));
    return line?.match(/<svg .*?<\/svg>/)?.[0] || '';
  };
  const address=String(email).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
  const tabs=['Devices','Jobs','Audit'];
  const title=tabs.find(t=>t.toLowerCase()===view)||tabs[0];
  const navigation=tabs.map(t=>`<button name="view" value="${t.toLowerCase()}"${title===t?' aria-current="page"':''}>${icon('data-view="'+t.toLowerCase()+'"')}${t}</button>`).join('');
  const latest=jobs.map(j=>j.events.at(-1));
  const shared=title==='Devices'&&Array.isArray(inventory);
  const online=shared?inventory.filter(d=>d.online).length:0;
  const notes=shared?['Company inventory','Agent connection reported','No current agent connection']:['In this staff session','Connected with consent','Waiting for approval'];
  const metrics=shared?[['Total devices',inventory.length],['Online',online],['Offline',inventory.length-online]]:[['Support requests',jobs.length],['Active',latest.filter(e=>e.state==='active').length],['Awaiting consent',latest.filter(e=>e.state==='pending').length]];
  const rows=shared?inventory.map(d=>({
    name:String(d.name).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;'),
    state:d.online?'online':'offline'
  })):jobs.flatMap((j,i)=>(title==='Audit'?j.events:[latest[i]]).map(e=>({
    ...e,number:jobs.length-i,mode:j.control?'Mouse and keyboard':'View only'
  }))).filter(e=>title!=='Devices'||['active','pending'].includes(e.state)).sort((a,b)=>b.at-a.at);
  const empty=shared?'No company devices available.':title==='Devices'?'No active or pending devices.':title==='Jobs'?'No support requests yet.':'No activity yet.';
  const devices=title==='Devices';
  const controls=shell.match(/<div class="filters">[\s\S]*?<\/div>\s*<\/div>/)?.[0];
  const filters=shared?controls?.replace('Search by device or friendly name','Search by device name'):controls?.replace('Search devices','Search support requests')
    .replace('Search by device or friendly name','Search request or mode')
    .replace('value="online">Online','value="active">Active')
    .replace('value="offline">Offline','value="pending">Awaiting consent');
  if(!filters)throw new Error('Invalid workspace filters');
  const time=e=>new Date(e.at).toISOString().slice(0,19).replace('T',' ');
  const status=e=>shared?(e.state==='online'?'Online':'Offline'):e.state==='pending'?'Awaiting consent':e.state;
  return head.replace('<html lang="en">','<html lang="en" data-theme="dark">')+`<script src="/assets/staff-ui.js" defer></script></head><body>
  <a class="skip" href="#main">Skip to content</a>
  <aside class="sidebar" aria-label="Workspace navigation">
    <a class="brand" href="/staff/workspace"><img class="brand-mark" src="/assets/ar-logo.png" alt="" width="40" height="40"><span><span class="brand-name">ABiT Remote</span><span class="brand-subtitle">Device workspace</span></span></a>
    <p class="nav-caption">WORKSPACE</p>
    <nav aria-label="Main navigation"><form class="nav" action="/staff/workspace">${navigation}</form></nav>
    <div class="sidebar-bottom">
      <div class="ownership"><strong>Your infrastructure. One workspace.</strong><span>Connect authorized devices and keep each action traceable.</span></div>
      <div class="account"><span class="avatar" aria-hidden="true">${address.charAt(0).toUpperCase()}</span><div class="account-text"><strong>${address.split('@')[0]}</strong><span>${address}</span></div></div>${staffLogoutForm(csrf,true)}</div>
  </aside>
  <main class="main" id="main">
    <header class="page-header"><div><div class="eyebrow">ABiT workspace</div><h1>${title}</h1><p class="subtitle">${shared?'Company devices · View only':'Attended support · Last 50 requests in this session'}</p></div>
    <div class="header-actions">
      <button class="button icon-button" id="themeButton" aria-label="Switch color theme">${icon('id="themeButton"')}</button>
      <a class="button" href="/staff/workspace?view=${title.toLowerCase()}">${icon('id="refreshButton"')}Refresh</a>
      <a class="button" href="/staff/attended" target="_blank" rel="noopener">Remote support</a>
      ${download?'<a class="button" href="/staff/attended/download">Download ABiT Remote</a>':''}
      <a class="button primary" id="addDeviceButton" href="/connect">${icon('id="addDeviceButton"')}Add device</a>
    </div></header>
    <div class="summary">${metrics.map(([label,n],i)=>`<div class="metric"><div><div class="metric-label">${label}</div><div class="metric-value">${n}</div>
      <div class="metric-note">${notes[i]}</div></div>
      <div class="metric-icon">${icon(['metricTotal','metricOnline','metricOffline'][i])}</div></div>`).join('')}</div>
    <div class="section-head"><div class="section-title"><h2>${shared?'Company devices':devices?'Your devices':title==='Jobs'?'Support jobs':'Activity record'}</h2>
      <span class="count" id="deviceCount">${rows.length}</span></div>
      ${devices?filters:''}</div>
    <div class="panel" id="deviceTablePanel"${rows.length?'':' hidden'}><div class="table-wrap"><table>
      <thead><tr>${shared?'<th>Device</th><th>Status</th>':'<th>Request</th><th>Mode</th><th>Status</th><th>Time (UTC)</th>'}</tr></thead>
      <tbody id="deviceRows">${rows.map(e=>shared?`<tr data-status="${e.state}"><td>${e.name}</td><td>${status(e)}</td></tr>`:`<tr data-status="${e.state}"><td>#${e.number}</td><td>${e.mode}</td><td>${status(e)}</td><td>${time(e)}</td></tr>`).join('')}</tbody>
    </table></div></div>
    ${devices?`<div class="device-grid" id="deviceCards" hidden>${rows.map(e=>shared?`<article class="device-card"><h3>${e.name}</h3><p>${status(e)}</p></article>`:`<article class="device-card">
      <h3>Request #${e.number}</h3><p>${e.mode} · ${status(e)}</p><small>${time(e)} UTC</small></article>`).join('')}</div>
      <div class="empty" id="noMatches" hidden>No matching devices. Try another search or status.</div>`:''}
    ${rows.length?'':`<div class="empty"><h3>${empty}</h3><p>${shared?'Refresh to check for newly connected devices.':'Open Remote support and enter the client ID to request access.'}</p></div>`}
    ${shared?`<p class="subtitle"><a href="/staff/workspace?view=jobs">Support jobs</a> · ${latest.filter(e=>e.state==='active').length} active · ${latest.filter(e=>e.state==='pending').length} awaiting consent</p>`:''}
    <p class="subtitle">For assigned servers, command jobs and server audit history, <a href="/login?returnTo=%2F">sign in with your Windows account</a>.</p>
  </main></body></html>`;
}
export function createRemotePlatform(options={}){
  const publicUrl=validatePublicUrl(options.publicUrl||'http://127.0.0.1:3895');
  const meshBaseUrl=options.meshBaseUrl||'http://127.0.0.1:3896/console/';
  const runtimeDirectory=path.resolve(options.runtimeDirectory||path.join(process.cwd(),'.runtime','abit-remote'));
  const pairingRelease=options.devicePairingRelease;
  if(pairingRelease&&(!pairingRelease.verified||pairingRelease.publicUrl!==publicUrl||path.resolve(pairingRelease.databasePath)!==path.join(runtimeDirectory,'auth.sqlite')))throw new Error('Device pairing release does not match this gateway');
  if(pairingRelease?.nodeArchiveBytes!==undefined&&!Buffer.isBuffer(pairingRelease.nodeArchiveBytes))throw new Error('Invalid verified Node archive');
  const nodeArchiveBytes=pairingRelease?.nodeArchiveBytes?Buffer.from(pairingRelease.nodeArchiveBytes):undefined;
  const brandIconAliases=['/favicon.ico','/favicon-303x303.png','/console/favicon.ico','/console/favicon-16x16.png','/console/favicon-32x32.png'];
  ensurePrivateDirectory(runtimeDirectory);
  const releaseLock=acquireLock(runtimeDirectory);
  let whatsappDev,auth,jobs,activity,proxy,polling,agentProxy,nativeBridge,attendedCleanup,staffSessions;
  const attendedOperators=new Set();
  let attendedClientBytes;
  try{
    if(options.staffOAuth&&options.enableAttendedSupport!==true)throw new Error('Staff sign-in requires attended support');
    if(options.enableAttendedSupport===true){
      if(!Array.isArray(options.attendedOperators))throw new Error('Explicit attended-support operator allowlist required');
      for(const id of options.attendedOperators)attendedOperators.add(id);
    }
    auth=options.auth||createRemoteAuth({
      dbPath:path.join(runtimeDirectory,'auth.sqlite'),keyFile:path.join(runtimeDirectory,'auth.key'),
      publicUrl,meshBaseUrl,tlsCa:options.tlsCa,allowedRedirectUris:options.allowedRedirectUris,loginMesh:options.loginMesh,
      googleClientId:options.googleClientId,googleMesh:options.googleMesh,entra:options.entra,entraMesh:options.entraMesh,ad:options.ad,adGoogleMigration:options.adGoogleMigration,staffSignInEnabled:!!options.staffOAuth,portalPassword:(...args)=>staffSessions.loginPassword(...args),onSessionEnded:sessionId=>{whatsappDev?.endSession(sessionId);proxy?.closeSession(sessionId);polling?.closeSession(sessionId);},
      onWorkIdentityEnded:userId=>nativeBridge?.closeOwner(userId).catch(()=>{}),
      persistentAuthorization:options.persistentAuthorization===undefined?true:options.persistentAuthorization,
      devicePairing:pairingRelease?{artifacts:pairingRelease.artifacts,backend:options.devicePairingBackend}:undefined
    });
    if(options.ad&&typeof auth.requireWorkIdentity!=='function')throw new Error('AD directory status verification is required');
    const requireWorkIdentity=ctx=>typeof auth.requireWorkIdentity==='function'?auth.requireWorkIdentity(ctx):Promise.resolve(null);
    const authenticateDashboard=async req=>{
      const ctx=await auth.authenticateDashboard(req);
      if(!ctx)return null;
      const status=await requireWorkIdentity(ctx);
      return status?.expiresAt===undefined?ctx:{...ctx,expiresAt:Math.min(ctx.expiresAt??Infinity,status.expiresAt)};
    };
    jobs=options.jobs||new RemoteJobStore({dbPath:path.join(runtimeDirectory,'jobs.sqlite'),keyFile:path.join(runtimeDirectory,'jobs.key')});
    const meshFactory=options.meshFactory||(ctx=>new MeshClient({baseUrl:meshBaseUrl,cookie:ctx.meshCookie,tlsCa:options.tlsCa,timeoutMs:30000,maxOutputBytes:10*1024*1024}));
    if(options.companyInventory && options.ad && auth.devicePairing){
      activity=activityStore.open(runtimeDirectory,{gateway:true});
    }
    const service=new RemoteService({jobs,meshFactory,activity,journalDirectory:options.remoteJournalDirectory});
    if(options.whatsappDev){
      const validOrigin=process.env.NODE_ENV==='test'?/^http:\/\/127\.0\.0\.1:\d+$/.test(publicUrl):
        process.env.NODE_ENV==='development'&&publicUrl==='http://127.0.0.1:43895';
      if(!validOrigin)
        throw new Error('WhatsApp requires local DEV');
      whatsappDev=createWhatsAppDev(service,{...options.whatsappDev,runtimeDirectory});
    }
    const whatsappBridge = process.env.NODE_ENV === 'test' && options.whatsappSimulationFactory
      ? options.whatsappSimulationFactory({service}) : whatsappDev?.bridge;
    const browserBridge=options.browserBridgeFactory?options.browserBridgeFactory({service,jobs}):new BrowserBridge({service,jobs,remoteRoot:options.remoteBrowserRoot});
    if(options.pollIntervalMs)service.pollIntervalMs=options.pollIntervalMs;
    nativeBridge=options.enableNativeDesktop?new NativeDesktopBridge({service,meshBaseUrl,tlsCa:options.tlsCa}):null;
    const app=express();app.disable('x-powered-by');app.set('trust proxy',options.trustLoopbackProxy===true?'loopback':false);
    app.use((req,res,next)=>{
      res.set({'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'});
      if(!req.path.startsWith('/console/'))res.set('Cache-Control','no-store');
      const hostname=String(req.headers.host||'').toLowerCase();
      const expected=new URL(publicUrl);
      const permittedHosts=new Set([expected.host.toLowerCase(),...(options.internalHosts||[])]);
      if(!permittedHosts.has(hostname))return res.status(421).json({error:{code:'HOST_DENIED'}});
      const publicBrandAsset=['GET','HEAD'].includes(req.method)&&[REMOTE_BRAND.logoPath,...brandIconAliases].includes(req.path);
      if(req.headers.origin&&req.headers.origin!==publicUrl&&!publicBrandAsset)return res.status(403).json({error:{code:'ORIGIN_DENIED'}});
      next();
    });
    app.get('/health',(_req,res)=>res.json({status:'ok',service:'abit-remote',version:PLATFORM_VERSION}));
    // The same public asset identifies the website and MCP connection.
    app.get(REMOTE_BRAND.logoPath,(_req,res)=>res.set({'Cache-Control':'public, max-age=3600','Access-Control-Allow-Origin':'*'}).type('image/png').sendFile(path.join(sourceDirectory,'abit-remote-ar.png')));
    app.get(brandIconAliases,(_req,res)=>res.set('Access-Control-Allow-Origin','*').redirect(308,REMOTE_BRAND.logoPath));
    auth.install(app);
    proxy=createConsoleProxy({publicUrl,meshBaseUrl,authenticate:req=>authenticateDashboard(req),tlsCa:options.tlsCa,websocketDiagnostic:event=>console.log(JSON.stringify(event))});
    if(options.meshAgentBaseUrl){
      agentProxy=createAgentProxy({publicUrl,meshAgentBaseUrl:options.meshAgentBaseUrl,tlsCa:options.tlsCa});
      app.use(async(req,res,next)=>{
        if(agentProxy.matchesHttp(req)&&!await authenticateDashboard(req))return agentProxy.middleware(req,res,next);
        next();
      });
    }
    app.use(proxy.middleware);
    const parseJson=express.json({limit:'8mb',inflate:false});
    const api=express.Router();
    api.use(async(req,res,next)=>{
      try{
        const ctx=await authenticateDashboard(req);
        if(!ctx)return res.status(401).json({error:{code:'AUTH_REQUIRED',message:'Sign in to ABiT Remote'}});
        if(req.headers['x-abit-session']&&req.headers['x-abit-session']!==ctx.sessionId)return res.status(401).json({error:{code:'SESSION_CHANGED',message:'This browser changed accounts. Reload to continue with the selected account.'}});
        req.abitPrincipal=ctx;next();
      }catch(error){next(error);}
    });
    api.use(parseJson);
    api.use((req,_res,next)=>{
      try{if(!['GET','HEAD','OPTIONS'].includes(req.method))auth.requireDashboardCsrf(req);next();}
      catch(error){next(error);}
    });
    polling=createConsolePolling({meshBaseUrl,tlsCa:options.tlsCa,authenticate:authenticateDashboard});
    api.post('/console/control',polling.handle);
    api.post('/console/handshake',(req,res)=>{
      const {stage,attempt}=req.body||{};
      if(!['initial-close','exhausted'].includes(stage)||!Number.isInteger(attempt)||attempt<0||attempt>2)
        return res.sendStatus(400);
      if(req.headers['x-abit-session']!==req.abitPrincipal.sessionId || !req.abitPrincipal.sessionId)
        return res.sendStatus(401);
      console.log(JSON.stringify({event:'console.websocket.client',stage,attempt}));
      res.sendStatus(204);
    });
    whatsappDev?.install(api);
    api.get('/me',(req,res)=>res.json({...(whatsappDev?.visible(req.abitPrincipal)?{whatsappDev:true}:{}),companyAudit:!!activity,canRemove:!!activity && activityStore.isAdmin(req.abitPrincipal),attendedSupport:attendedOperators.has(req.abitPrincipal.userId),attendedDownload:attendedOperators.has(req.abitPrincipal.userId)&&!!attendedClientBytes,userId:req.abitPrincipal.userId,sessionId:req.abitPrincipal.sessionId,displayName:req.abitPrincipal.displayName,email:req.abitPrincipal.email,csrf:auth.dashboardCsrf(req),version:PLATFORM_VERSION,monthlyToolCallLimit:null}));
    // The dashboard may show public inventory fields. Never use that list to authorize actions.
    const dashboardInventory=own=>companyInventory.merge(runtimeDirectory,own)
      .filter(device=>!activity?.blocked(device.deviceId));
    api.get('/devices',async(req,res)=>{
      const ctx=req.abitPrincipal;
      const own=await service.listDevices(ctx);
      const shared=options.companyInventory===true && options.ad &&
        isAdNativeIdentity({_id:ctx.userId,email:ctx.email},options.ad);
      res.json(shared?dashboardInventory(own):own);
    });
    api.post('/devices/remove',async(req,res)=>{
      const ctx=req.abitPrincipal;
      if(!activity || !activityStore.isAdmin(ctx))return res.status(403).json({error:{code:'ADMIN_REQUIRED'}});
      const {device_id,confirmation}=req.body||{};
      const result=await service.permittedDevice(ctx,device_id,async(_client,device)=>{
        await requireWorkIdentity(ctx);
        return activity.remove(ctx,device,confirmation);
      });
      res.json(result);
    });
    api.put('/devices/label',async(req,res)=>res.json(await service.setDeviceLabel(req.abitPrincipal,req.body)));
    api.get('/jobs',(req,res)=>res.json(jobs.list(req.abitPrincipal.userId,Number(req.query.limit)||50)));
    api.get('/jobs/:id',async(req,res)=>res.json(await service.jobStatus(req.abitPrincipal,req.params.id)));
    api.post('/jobs',async(req,res)=>res.status(202).json(await service.submitShell(req.abitPrincipal,req.body)));
    api.post('/jobs/:id/cancel',async(req,res)=>res.json(await service.cancelJob(req.abitPrincipal,req.params.id)));
    api.post('/jobs/:id/reconcile',async(req,res)=>res.json(await service.reconcileJob(req.abitPrincipal,req.params.id)));
    api.get('/audit',(req,res)=>res.json(activity?activity.list(req.abitPrincipal,req.query.limit,req.query.offset,req.query.q,{ownOnly:true}):jobs.auditLog(req.abitPrincipal.userId,Number(req.query.limit)||50)));
    // Attended customer support is a separate opt-in pilot, never a permanent Mesh device grant.
    if(options.enableAttendedSupport===true){
      const allowedOperators=attendedOperators;
      if(!allowedOperators.size||[...allowedOperators].some(id=>typeof id!=='string'||!/^user\/[^/]*\/[^/]+$/.test(id)))throw new Error('Explicit attended-support operator allowlist required');
      if(options.attendedClientSha256!==undefined){
        const filename=path.join(runtimeDirectory,'ABiT.Remote.Client.exe');
        const st=lstatSync(filename);
        if(!/^[a-f0-9]{64}$/.test(options.attendedClientSha256)||!st.isFile()||st.isSymbolicLink()||realpathSync(filename)!==filename||st.uid!==process.getuid()||(st.mode&0o077)!==0||st.size<2||st.size>134217728)throw new Error('Invalid private attended client artifact');
        const bytes=readFileSync(filename);
        if(bytes.subarray(0,2).toString()!=='MZ'||createHash('sha256').update(bytes).digest('hex')!==options.attendedClientSha256)throw new Error('Attended client artifact hash mismatch');
        attendedClientBytes=bytes;
        // Authenticated download only; neither a static path nor an anonymous URL.
        app.get('/attended/download',async(req,res)=>{
          const ctx=await authenticateDashboard(req);
          if(!ctx)return res.status(401).set('Cache-Control','no-store').end();
          if(!allowedOperators.has(ctx.userId))return res.status(403).set('Cache-Control','no-store').end();
          res.set({'Cache-Control':'private, no-store','Content-Disposition':'attachment; filename="ABiT.Remote.Client.exe"','X-Content-Type-Options':'nosniff','Content-Type':'application/octet-stream','X-ABit-SHA256':options.attendedClientSha256}).send(attendedClientBytes);
        });
      }
      const registry=new AttendedRegistry({audit:event=>console.log(JSON.stringify(event))});
      attendedCleanup=setInterval(()=>registry.reap(),1000);attendedCleanup.unref();
      const operatorPage=async(req,res)=>{
        const ctx=await authenticateDashboard(req);
        if(!ctx)return res.redirect(303,'/login?returnTo=%2Fattended');
        if(!allowedOperators.has(ctx.userId))return res.sendStatus(403);
        res.set('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
        res.sendFile(path.join(sourceDirectory,'abit-attended-operator.html'));
      };
      app.get('/attended',operatorPage);
      app.get('/assets/attended-operator.js',(_req,res)=>res.type('text/javascript').sendFile(path.join(sourceDirectory,'abit-attended-operator.js')));
      installAttended({app,api,registry,parseJson:express.json({limit:'1500kb',inflate:false}),allowedOperators});
      if(options.staffOAuth){
        // Bounded operational events only. Never log users, cookies, OAuth codes, or tokens.
        const diagnostic=(stage,outcome)=>{
          let fd;
          try{
            fd=openSync(path.join(runtimeDirectory,'staff-auth-diagnostics.jsonl'),constants.O_WRONLY|constants.O_APPEND|constants.O_CREAT|constants.O_NOFOLLOW,0o600);
            const st=fstatSync(fd);if(!st.isFile()||st.uid!==process.getuid()||(st.mode&0o077)!==0||st.nlink!==1||st.size>=262144)return;
            if(!/^[a-z-]{1,40}$/.test(stage)||!/^[a-z-]{1,24}$/.test(outcome))return;
            writeSync(fd,JSON.stringify({at:new Date().toISOString(),stage,outcome})+'\n');
          }catch{/* Diagnostics failure must never grant access or block valid login. */}finally{if(fd!==undefined)closeSync(fd);}
        };
        const provider=options.staffOAuth.provider||createErpStaffProvider({...options.staffOAuth,publicUrl,diagnostic});
        staffSessions=createErpStaffSessions({publicUrl,provider,onEnded:sid=>registry.endOperatorSession(sid),diagnostic});
        const staff=express.Router();
        staff.use(express.urlencoded({limit:'8kb',extended:false}));
        // Same-origin form submissions need a non-opaque Origin for CSRF validation.
        staff.use(['/workspace','/attended','/logout'],(_req,res,next)=>{
          res.set({'Referrer-Policy':'same-origin','Cache-Control':'private, no-store'});
          next();
        });
        staff.post('/logout',(req,res,next)=>{if(req.headers.origin===publicUrl)auth.clearPairing?.(req,res);next();});
        staffSessions.install(staff);
        staff.get('/workspace',async(req,res)=>{
          res.set({'Cache-Control':'private, no-store','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"});
          try{
            const session=await staffSessions.authenticate(req);
            const inventory=options.companyInventory===true && options.ad ? dashboardInventory([]) : null;
            return res.type('html').send(staffWorkspace(session.ctx.email,!!attendedClientBytes,req.query.view,registry.workspace(session.ctx),session.csrf,inventory));
          }catch(e){
            if(e?.status===401||e?.status===403)return res.redirect(303,'/login');
            return res.status(503).send('Workspace unavailable. Please retry.');
          }
        });
        staff.get('/attended',async(req,res)=>{
          let session;
          try{session=await staffSessions.authenticate(req);}catch(e){
            if(e?.status===401||e?.status===403)return res.redirect(303,'/login?returnTo=%2Fattended');
            return res.status(503).set('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
              .type('html').send('<h1>Staff identity verification temporarily unavailable</h1><p>Remote control remains disabled. <a href="/staff/attended">Retry verification</a>.</p>');
          }
          res.set('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
          const html=readFileSync(path.join(sourceDirectory,'abit-attended-operator.html'),'utf8').replace('<a href="/">Device workspace</a>','<div><a href="/staff/workspace">Device workspace</a> · <a href="/staff/attended/download">Download client EXE</a> · '+staffLogoutForm(session.csrf)+'</div>');
          return res.type('html').send(html);
        });
        const staffApi=express.Router();
        staffApi.use(async(req,res,next)=>{
          try{const session=await staffSessions.authenticate(req);if(req.method!=='GET')staffSessions.authorizePost(req,session);req.staffSession=session;next();}
          catch(e){res.status(e.status||403).json({error:{code:e?.status===503?'STAFF_UNAVAILABLE':'STAFF_DENIED'}});}
        });
        staffApi.use(express.json({limit:'1500kb',inflate:false}));
        staffApi.get('/me',(req,res)=>res.json({sessionId:req.staffSession.ctx.sessionId,email:req.staffSession.ctx.email,csrf:req.staffSession.csrf,attendedSupport:true,attendedDownload:!!attendedClientBytes}));
        for(const [action,invoke] of Object.entries({
          request:(ctx,b)=>registry.request(ctx,b.id,b.control),
          select:(ctx,b)=>registry.select(ctx,b.id,b.requestId,b.monitor),
          status:(ctx,b)=>registry.status(ctx,b.id,b.requestId),
          input:(ctx,b)=>registry.input(ctx,b.id,b.requestId,b.seq,b.event),
          stop:(ctx,b)=>registry.stopOperator(ctx,b.id,b.requestId)
        }))staffApi.post('/attended/'+action,(req,res)=>{try{
          const result=invoke(req.staffSession.ctx,req.body);
          if(action==='status'&&result.state==='active')staffSessions.renewActiveSupport(req,res,req.staffSession);
          res.json(result);
        }catch(e){res.status(e.status||500).json({error:{code:e.status?e.code:'INTERNAL_ERROR'}});}});
        staff.use('/api',staffApi);
        staff.get('/attended/download',async(req,res)=>{
          try{await staffSessions.authenticate(req);}catch{return res.sendStatus(403);}
          if(!attendedClientBytes)return res.sendStatus(404);
          return res.set({'Cache-Control':'private, no-store','Content-Disposition':'attachment; filename="ABiT.Remote.Client.exe"','X-Content-Type-Options':'nosniff','Content-Type':'application/octet-stream','X-ABit-SHA256':options.attendedClientSha256}).send(attendedClientBytes);
        });
        staff.use((_req,res)=>res.sendStatus(404));
        app.use('/staff',staff);
      }
    }
    app.use('/api',api);
    app.post('/mcp',async(req,res,next)=>{
      try{
        const ctx=await auth.authenticateBearer(req);
        if(!ctx){res.set('WWW-Authenticate','Bearer resource_metadata="'+publicUrl+'/.well-known/oauth-protected-resource/mcp"');return res.status(401).json({error:'invalid_token'});}
        req.abitPrincipal=ctx;next();
      }catch(error){next(error);}
    },parseJson,async(req,res,next)=>{
      let mcp,transport;
      try{
        const ctx=req.abitPrincipal;
        mcp=createDeviceMcp({ctx,service,jobs,publicUrl,browserBridge,nativeBridge,whatsappBridge,requireWorkIdentity});
        transport=new StreamableHTTPServerTransport({sessionIdGenerator:undefined,enableJsonResponse:true});
        res.on('close',()=>{transport.close().catch(()=>{});mcp.close().catch(()=>{});});
        await mcp.connect(transport);
        await transport.handleRequest(req,res,req.body);
      }catch(error){if(!res.headersSent)next(error);else res.destroy();}
    });
    app.all('/mcp',(_req,res)=>res.set('Allow','POST').status(405).json({error:{code:'METHOD_NOT_ALLOWED'}}));
    app.get('/assets/staff-ui.js',(_req,res)=>res.type('text/javascript').sendFile(path.join(sourceDirectory,'abit-staff-ui.js')));
    app.get('/assets/app.js',(_req,res)=>res.type('text/javascript').sendFile(path.join(sourceDirectory,'abit-remote-ui.js')));
    app.get('/assets/connect.js',(_req,res)=>res.type('text/javascript').sendFile(path.join(sourceDirectory,'abit-remote-connect.js')));
    app.get('/connect',async(req,res)=>{
      const principal=await authenticateDashboard(req);
      res.set({'Referrer-Policy':'same-origin','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"});
      res.type('html').send(renderDeviceConnect({publicUrl,principal,enabled:Boolean(pairingRelease&&auth.devicePairing),linuxEnabled:Boolean(pairingRelease?.linuxInstaller&&auth.devicePairing)}));
    });
    for(const [route,filename,key] of [
      ['/install/windows.ps1','abit-connect-windows.ps1','installer'],
      ['/install/windows-bootstrap.ps1','abit-device-bootstrap.ps1','bootstrapBytes']
    ])app.get(route,(_req,res)=>{
      if(!pairingRelease||!auth.devicePairing)return res.status(404).json({error:{code:'DEVICE_PAIRING_UNAVAILABLE'}});
      res.set('Content-Disposition','attachment; filename="'+filename+'"').type('text/plain').send(pairingRelease[key]);
    });
    app.get('/install/linux.sh',(_req,res)=>{
      if(!pairingRelease?.linuxInstaller||!auth.devicePairing)return res.status(404).json({error:{code:'DEVICE_PAIRING_UNAVAILABLE'}});
      res.set('Content-Disposition','attachment; filename="abit-connect-linux.sh"').type('text/plain').send(pairingRelease.linuxInstaller);
    });
    app.get(WINDOWS_NODE_ARCHIVE.route,(req,res)=>{
      if(req.originalUrl!==WINDOWS_NODE_ARCHIVE.route||!pairingRelease||!auth.devicePairing||!nodeArchiveBytes)return res.status(404).json({error:{code:'NODE_ARCHIVE_UNAVAILABLE'}});
      res.set({'Content-Disposition':'attachment; filename="'+WINDOWS_NODE_ARCHIVE.filename+'"','Content-Length':String(nodeArchiveBytes.length)})
        .type('application/zip').send(nodeArchiveBytes);
    });
    app.get('/',async(req,res)=>{
      if(!await authenticateDashboard(req))return res.redirect(303,'/login');
      res.set('Content-Security-Policy',"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
      res.sendFile(path.join(sourceDirectory,'abit-remote-ui.html'));
    });
    app.use((_req,res)=>res.status(404).json({error:{code:'NOT_FOUND'}}));
    app.use((error,_req,res,_next)=>{
      const code=error?.code,status=error?.status||(
        ['DEVICE_DENIED','IDENTITY_MISMATCH','CSRF_INVALID'].includes(code)?403:
        ['NOT_FOUND'].includes(code)?404:
        ['REQUEST_CONFLICT','TERMINAL_JOB'].includes(code)?409:
        error?.name==='ZodError'||['INVALID_ARGUMENT','SHELL_MISMATCH'].includes(code)?400:502
      );
      res.status(status).json({error:error?.name==='ZodError'?{code:'INVALID_ARGUMENT',message:'Invalid operation parameters'}:publicError(error)});
    });
    const server=http.createServer(app);
    server.on('upgrade',async(req,socket,head)=>{
      try{
        if(agentProxy?.matchesUpgrade(req)&&!await authenticateDashboard(req)){await agentProxy.upgrade(req,socket,head);return;}
        if(!await proxy.upgrade(req,socket,head))socket.destroy();
      }catch{socket.destroy();}
    });
    let closed=false;
    async function close(){
      if(closed)return;closed=true;
      clearInterval(attendedCleanup);staffSessions?.close();polling.close();proxy.close();agentProxy?.close();service.stopping=true;server.closeIdleConnections();
      await new Promise(resolve=>server.listening?server.close(resolve):resolve());
      await nativeBridge?.close();
      await service.waitForIdle();
      whatsappDev?.close();activity?.close();auth.close();jobs.close();releaseLock();
    }
    return {app,server,service,jobs,auth,publicUrl,close};
  }catch(error){clearInterval(attendedCleanup);staffSessions?.close();polling?.close();proxy?.close();agentProxy?.close();whatsappDev?.close();activity?.close();auth?.close();jobs?.close();releaseLock();throw error;}
}

if(process.argv[1]&&import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href){
  const host=process.env.ABIT_BIND_HOST||'127.0.0.1',port=Number(process.env.ABIT_PORT||3895);
  if(!['127.0.0.1','::1','localhost'].includes(host)&&process.env.ABIT_ALLOW_EXTERNAL_BIND!=='true')throw new Error('Use a loopback reverse proxy or explicitly configure ABIT_ALLOW_EXTERNAL_BIND');
  if(!Number.isInteger(port)||port<1||port>65535)throw new Error('Invalid ABIT_PORT');
  const publicUrl=process.env.ABIT_PUBLIC_URL||'http://127.0.0.1:'+port;
  const entra=(process.env.ABIT_ENTRA_TENANT_ID||process.env.ABIT_ENTRA_CLIENT_ID)?{
    tenantId:process.env.ABIT_ENTRA_TENANT_ID,clientId:process.env.ABIT_ENTRA_CLIENT_ID,
    requiredGroupIds:(process.env.ABIT_ENTRA_REQUIRED_GROUP_IDS||'').split(',').map(value=>value.trim()).filter(Boolean),
    upnDomains:(process.env.ABIT_ENTRA_UPN_DOMAINS||'abitcons.com').split(',').map(value=>value.trim()).filter(Boolean)
  }:undefined;
  const {ad,adGoogleMigration}=adOptionsFromEnvironment(process.env);
  const devicePairingRelease=process.env.ABIT_DEVICE_PAIRING_ENABLED==='1'?await loadDevicePairingRelease({
    publicUrl,runtimeDirectory:process.env.ABIT_RUNTIME_DIR,meshConfigPath:process.env.ABIT_MESH_CONFIG,
    googleClientId:process.env.ABIT_GOOGLE_CLIENT_ID,entra,ad,adGoogleMigration,meshBaseUrl:process.env.ABIT_MESH_BASE_URL,meshAgentBaseUrl:process.env.ABIT_MESH_AGENT_BASE_URL
  }):undefined;
  // Only release automation may create this private manifest; absent means no attended release.
  const manifestPath=path.join(process.env.ABIT_RUNTIME_DIR||path.join(process.cwd(),'.runtime','abit-remote'),'attended-release.json');
  let attendedRelease;
  if(existsSync(manifestPath)){
    const st=lstatSync(manifestPath);
    if(!st.isFile()||st.isSymbolicLink()||realpathSync(manifestPath)!==manifestPath||st.uid!==process.getuid()||(st.mode&0o077)!==0||st.size>4096)throw new Error('Invalid private attended release manifest');
    attendedRelease=JSON.parse(readFileSync(manifestPath,'utf8'));
    if(attendedRelease?.schema!==1||!Array.isArray(attendedRelease.operators)||!attendedRelease.operators.length||!attendedRelease.operators.every(id=>/^user\/console\/~ad:S-[0-9-]+$/.test(id))||! /^[a-f0-9]{64}$/.test(attendedRelease.sha256))throw new Error('Invalid attended release profile');
  }
  let staffOAuth;
  const staffConfigPath=path.join(process.env.ABIT_RUNTIME_DIR||path.join(process.cwd(),'.runtime','abit-remote'),'staff-oauth.json');
  if(existsSync(staffConfigPath)){
    const st=lstatSync(staffConfigPath);
    if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1||realpathSync(staffConfigPath)!==staffConfigPath||st.uid!==process.getuid()||(st.mode&0o077)!==0||st.size>16384)throw new Error('Invalid private staff OAuth configuration');
    const config=JSON.parse(readFileSync(staffConfigPath,'utf8'));
    if(config.schema!==1||Object.keys(config).some(k=>!['schema','clientId','clientSecret','approvedUsers'].includes(k)))throw new Error('Invalid staff OAuth profile');
    staffOAuth={clientId:config.clientId,clientSecret:config.clientSecret,approvedUsers:config.approvedUsers};
  }
  const whatsappDev=process.env.ABIT_WA_DEV==='1'?{
    scope:{groups:JSON.parse(process.env.ABIT_WA_GROUPS||"[]"),owner:process.env.ABIT_WA_OWNER,device:process.env.ABIT_WA_DEVICE,account:process.env.ABIT_WA_ACCOUNT,
      chat:process.env.ABIT_WA_CHAT,senders:(process.env.ABIT_WA_SENDERS||'').split(','),extension:process.env.ABIT_WA_EXTENSION},
    handoff:{modulePath:process.env.ABIT_WA_HANDOFF_MODULE,projectUrl:process.env.ABIT_WA_CHATGPT_URL||undefined},
    erpFile:process.env.ABIT_WA_ERP_FILE,
    erp:{origin:process.env.ABIT_WA_ERP_DEV_ORIGIN,token:process.env.ABIT_WA_ERP_DEV_TOKEN,project:process.env.ABIT_WA_PROJECT}
  }:undefined;
  if(whatsappDev && host!=='127.0.0.1') throw new Error('WhatsApp requires loopback');
  const platform=createRemotePlatform({
    whatsappDev,publicUrl,devicePairingRelease,staffOAuth,companyInventory:publicUrl==='https://mcp.abit.ai' && !!devicePairingRelease,
    meshBaseUrl:process.env.ABIT_MESH_BASE_URL||'http://127.0.0.1:3896/console/',
    meshAgentBaseUrl:process.env.ABIT_MESH_AGENT_BASE_URL,
    enableNativeDesktop:process.env.ABIT_ENABLE_NATIVE_DESKTOP==='true',
    googleClientId:process.env.ABIT_GOOGLE_CLIENT_ID||undefined,entra,ad,adGoogleMigration,
    runtimeDirectory:process.env.ABIT_RUNTIME_DIR,
    enableAttendedSupport:!!attendedRelease||process.env.ABIT_ENABLE_ATTENDED_SUPPORT==='1',
    attendedOperators:attendedRelease?attendedRelease.operators:(process.env.ABIT_ATTENDED_OPERATORS?JSON.parse(process.env.ABIT_ATTENDED_OPERATORS):[]),
    attendedClientSha256:attendedRelease?.sha256||process.env.ABIT_ATTENDED_CLIENT_SHA256||undefined,
    allowedRedirectUris:process.env.ABIT_OAUTH_REDIRECT_URIS?JSON.parse(process.env.ABIT_OAUTH_REDIRECT_URIS):undefined,
    internalHosts:process.env.ABIT_INTERNAL_HOSTS?JSON.parse(process.env.ABIT_INTERNAL_HOSTS):[],
    trustLoopbackProxy:process.env.ABIT_TRUST_LOOPBACK_PROXY==='true',
    tlsCa:process.env.ABIT_MESH_CA_FILE?readFileSync(process.env.ABIT_MESH_CA_FILE):undefined
  });
  platform.server.listen(port,host,()=>console.log(JSON.stringify({event:'gateway.started',version:PLATFORM_VERSION,bind:host,port,publicUrl:platform.publicUrl})));
  const shutdown=async()=>{
    const deadline=setTimeout(()=>process.exit(1),35000);deadline.unref();
    try{await platform.close();clearTimeout(deadline);process.exit(0);}
    catch(error){console.error(JSON.stringify({event:'gateway.stop_failed',...publicError(error)}));process.exit(1);}
  };
  process.once('SIGTERM',shutdown);process.once('SIGINT',shutdown);
  platform.server.on('error',async error=>{console.error(JSON.stringify({event:'gateway.failed',...publicError(error)}));await platform.close();process.exit(1);});
}
