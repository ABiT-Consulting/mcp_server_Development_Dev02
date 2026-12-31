// DEV only. The dashboard arms the capture. A separate toolbar click grants this tab.
const DASHBOARD = 'http://127.0.0.1:43895';
const CHAT = 'https://web.whatsapp.com';
const badge = text=>chrome.action.setBadgeText({text});

function collect(origin,chat,senders,baseline,known){
  if(location.origin!==origin || window.top!==window) return {status:'wrong-tab'};
  const root=document.querySelector('#main');
  if(!root || document.querySelectorAll('#main').length!==1) return {status:'no-chat'};
  const rows=[...root.querySelectorAll('[data-id]')].filter(n=>n.matches('.message-in,.message-out') ||
    n.querySelector('.message-in,.message-out'));
  if(!rows.length) return {status:'no-history'};
  const messages=[], ids=[];
  let after=baseline;
  for(const row of rows){
    const match=/^(true|false)_([^_]+)_([a-zA-Z0-9-]+)(?:_([^_]+))?$/.exec(row.dataset.id);
    if(!match||match[2]!==chat) return {status:'check-chat'};
    const [,out,,id,participant]=match;
    ids.push(id);
    if(id===known.at(-1)) {after=true;continue;}
    if(baseline||!after||out==='true') continue;
    const sender=participant || (chat.endsWith('@c.us')?chat:null);
    if(!sender||!senders.includes(sender)) continue;
    const parts=row.querySelectorAll('[data-pre-plain-text] span.selectable-text');
    if(parts.length!==1) return {status:'review-layout'};
    const text=parts[0].textContent.trim();
    if(!text||text.length>2048) return {status:'review-content'};
    messages.push({message:id,sender,text});
  }
  if(!after) return {status:'history-gap'};
  if(!baseline && document.activeElement?.isContentEditable) return {status:'typing'};
  if(messages.length>20) return {status:'history-gap'};
  return {status:'ok',ids:ids.slice(-1),messages};
}

async function bind(tab){
  const {pending}=await chrome.storage.session.get('pending');
  if(!pending || pending.until<Date.now() || new URL(tab.url).origin!==CHAT) return badge('STOP');
  const [frame]=await chrome.scripting.executeScript({target:{tabId:tab.id},func:collect,
    args:[CHAT,pending.chat,pending.senders,true,[]]});
  if(frame.result?.status!=='ok'||!frame.documentId) return badge('CHECK');
  await chrome.storage.session.set({bound:{...pending,tabId:tab.id,documentId:frame.documentId,
    known:frame.result.ids,until:Date.now()+30*60*1000},pending:null});
  await badge('DEV');
}
chrome.action.onClicked.addListener(tab=>bind(tab).catch(()=>badge('ERR')));

async function handle(req,sender){
  if(sender.origin!==DASHBOARD || sender.frameId!==0 || !sender.tab ||
      !/^[a-f0-9-]{36}$/.test(req.nonce)) return {status:'denied'};
  const dashboard=sender.documentId;
  if(req.op==='arm'){
    if(typeof req.chat!=='string'||!Array.isArray(req.senders)) return {status:'denied'};
    await chrome.storage.session.set({bound:null,pending:{dashboard,nonce:req.nonce,chat:req.chat,
      senders:req.senders,until:Date.now()+90000}});
    await badge('PAIR');
    return {status:'click-toolbar'};
  }
  const {bound:b}=await chrome.storage.session.get('bound');
  if(req.op==='stop'&&!b){
    const {pending}=await chrome.storage.session.get('pending');
    if(pending?.dashboard===dashboard&&pending.nonce===req.nonce){
      await chrome.storage.session.remove('pending');await badge('');
    }
    return {status:'stopped'};
  }
  if(!b || b.dashboard!==dashboard || b.nonce!==req.nonce) return {status:'not-paired'};
  if(req.op==='stop'||b.until<Date.now()){
    await chrome.storage.session.remove(['bound','pending']);await badge('');
    return {status:'stopped'};
  }
  if(req.op==='ack' && req.ticket && req.ticket===b.ticket){
    await chrome.storage.session.set({bound:{...b,known:b.next,ticket:null,next:null}});
    return {status:'ack'};
  }
  if(req.op!=='poll') return {status:'denied'};
  const [frame]=await chrome.scripting.executeScript({target:{tabId:b.tabId,documentIds:[b.documentId]},
    func:collect,args:[CHAT,b.chat,b.senders,false,b.known]});
  if(frame.result.status!=='ok')return {status:frame.result.status};
  const ticket=crypto.randomUUID();
  await chrome.storage.session.set({bound:{...b,ticket,next:frame.result.ids}});
  return {status:'ok',ticket,messages:frame.result.messages};
}
chrome.runtime.onMessageExternal.addListener((req,sender,reply)=>{
  handle(req,sender).then(reply,()=>reply({status:'reconnect'}));
  return true;
});
