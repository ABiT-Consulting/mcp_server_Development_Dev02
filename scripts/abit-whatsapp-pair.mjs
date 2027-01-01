// Local pairing diagnostics for an installed MV3 extension without a configured gateway.
// No chat ID, sender grant, message endpoint, model access or ERP adapter.
import {createServer} from 'node:http';
import {randomUUID} from 'node:crypto';
import {pathToFileURL} from 'node:url';

function client(extension,nonce){
  const out=document.querySelector('output'),button=document.querySelector('button');
  const call=(op,extra={})=>chrome.runtime.sendMessage(extension,{nonce,op,...extra});
  let stopped=false,last='';
  const sleep=()=>new Promise(resolve=>setTimeout(resolve,2000));
  async function stop(){
    if(stopped)return;
    stopped=true;
    button.disabled=true;
    try{await call('stop');}catch{}
    out.textContent='Stopped';
  }
  button.onclick=stop;
  addEventListener('pagehide',stop,{once:true});
  async function start(){
    const arm=await call('arm',{sidebar:true,auto:false,chat:'',senders:[],groups:[{label:'ABiT'}]});
    if(arm?.status!=='click-toolbar')throw Error();
    const deadline=Date.now()+90000;
    out.textContent='Click the ABiT extension on WhatsApp Web within 90 seconds.';
    while(!stopped){
      const result=await call('poll');
      if(stopped)return;
      if(result.status==='not-paired'){
        if(Date.now()>deadline)throw Error();
      }else{
        if(result.status!=='ok'||result.summary?.length!==1)throw Error();
        const item=result.summary[0];
        if(item.index!==0||item.verified)throw Error();
        const count=item.state==='unread'&&Number.isInteger(item.count)?item.count:0;
        const state=item.state;
        const code=state+'/'+count;
        if(last!==code){
          const r=await fetch('/badge/'+code,{method:'POST',headers:{'X-Pair':nonce}});
          if(!r.ok)throw Error();
          last=code;
          out.textContent='Paired · ABiT · '+(count?count+' unread':state)+' · Group ID unverified';
        }
      }
      await sleep();
    }
  }
  start().catch(async()=>{await stop();out.textContent='Pairing unavailable or expired. Check the extension and reload.';});
}
export function pairingServer(extension){
  if(!/^[a-p]{32}$/.test(extension))throw Error('Invalid extension ID');
  let receipt={state:'waiting'},session;
  const server=createServer((req,res)=>{
    const host='127.0.0.1:'+server.address().port;
    const deny=()=>{res.writeHead(403);res.end();};
    if(req.headers.host!==host||req.headers['transfer-encoding']||Number(req.headers['content-length']||0)!==0)return deny();
    const nonce=randomUUID();
    res.setHeader('Cache-Control','no-store');
    res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'; connect-src 'self'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; base-uri 'none'");
    if(req.method==='GET'&&req.url==='/'&&['none','same-origin'].includes(req.headers['sec-fetch-site'])){
      session=nonce;receipt={state:'opened'};
      res.setHeader('Content-Type','text/html; charset=utf-8');
      return res.end(`<!doctype html><meta charset="utf-8"><title>ABiT • DEV pairing</title>
<style nonce="${nonce}">body{font:18px system-ui;max-width:650px;margin:12vh auto;padding:24px;color:#163350}output{display:block;background:#e6f7f3;padding:22px;border-radius:10px}button{padding:12px 22px;background:#163350;color:white;border:0;border-radius:8px}</style>
<h1>ABiT · WhatsApp DEV</h1><output role="status">Connecting…</output>
<p>Keep this tab open. In WhatsApp Web, make the ABiT row visible without opening it. This check only looks for the exact label on rows without an ID. A missing row does not imply zero unread.</p>
<p>Message access, replies and ERP actions are disabled.</p><button>Stop pairing</button>
<script nonce="${nonce}">(${client.toString()})('${extension}','${nonce}')</script>`);
    }
    if(req.method==='GET'&&req.url==='/status'&&!req.headers.origin&&!req.headers['sec-fetch-site']){
      res.setHeader('Content-Type','application/json');
      return res.end(JSON.stringify(receipt));
    }
    const m=/^\/badge\/(unread|unread-unknown|no-badge|ambiguous|not-visible)\/(0|[1-9]\d{0,4})$/.exec(req.url);
    if(req.method!=='POST'||!m||!session||req.headers.origin!=='http://'+host||
        req.headers['x-pair']!==session||(m[1]==='unread')!==(Number(m[2])>0))return deny();
    receipt={state:m[1],count:Number(m[2])||null,at:new Date().toISOString()};
    res.writeHead(204);res.end();
  });
  return server;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  const srv=pairingServer(process.argv[2]);
  srv.listen(43895,'127.0.0.1');
  setTimeout(()=>{srv.close();srv.closeAllConnections();},30*60*1000).unref();
}
