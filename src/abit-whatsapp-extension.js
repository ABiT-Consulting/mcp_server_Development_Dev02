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


// Executed in the isolated world. Inspect only mounted sidebar rows. Never click,
// scroll, scrape previews, or treat display names as authenticated identities.
function unreadGroups(origin,groups){
  if(location.origin!==origin||window.top!==window) return {status:'wrong-tab'};
  const pane=document.querySelector('#pane-side');
  if(!pane||document.querySelectorAll('#pane-side').length!==1)return {status:'no-sidebar'};
  const rows=[...new Set([...pane.querySelectorAll('[role="row"],[role="listitem"]')]
    .filter(row=>!row.closest('[hidden],[aria-hidden="true"]'))
    .map(row=>row.closest('[role="listitem"]')||row))];
  // A toolbar click without a dashboard grant may only count compatible rows.
  if(groups===null){
    const ids=new Map();
    for(const row of rows){
      if(!row.getClientRects().length)continue;
      const id=row.getAttribute('data-jid')||row.getAttribute('data-id');
      if(!/^[0-9-]{1,35}@g\.us$/.test(id))continue;
      const badges=[...row.querySelectorAll('[aria-label]')].filter(n=>/unread/i.test(n.ariaLabel));
      const count=badges.length===1?Number(/^(\d+) unread messages?$/i.exec(badges[0].ariaLabel)?.[1]):0;
      ids.set(id,ids.has(id)?null:count>=1&&count<=100);
    }
    const unique=[...ids.values()].filter(v=>v!==null);
    return {status:'layout',rows:rows.length,groups:unique.length,unread:unique.filter(Boolean).length};
  }
  const summary=groups.map(({jid,label},index)=>{
    const candidates=[];
    for(const row of rows){
      const raw=row.getAttribute('data-jid')||row.getAttribute('data-id')||'';
      const id=raw.match(/(?:^|_)([0-9-]+@g\.us)(?:_|$)/)?.[1];
      // The pairing page has no JID. Its match is only for a badge, never a read grant.
      if(jid===undefined){
        const title=row.querySelector('span[title], [dir="auto"][title]')?.title;
        const normalize=v=>v?.normalize('NFC').replace(/[\u200e\u200f]/g,'').trim();
        if(title&&label&&normalize(title)===normalize(label)&&row.getClientRects().length)
          candidates.push({row,verified:false});
      }else if(id? id===jid : !raw && row.querySelector('span[title]')?.title===label){
        candidates.push({row,verified:!!id});
      }
    }
    if(candidates.length!==1)return {index,state:candidates.length?'ambiguous':'not-visible'};
    const {row,verified}=candidates[0];
    const badges=[...row.querySelectorAll('[aria-label]')].map(n=>n.getAttribute('aria-label'))
      .filter(v=>/unread|غیر پڑھے|غير مقروء/i.test(v));
    const values=badges.map(v=>/^([0-9]{1,5}) unread messages?$/i.exec(v.trim())?.[1]).filter(Boolean);
    const count=values.length===1&&badges.length===1?Number(values[0]):null;
    return {index,verified,state:count?'unread':badges.length?'unread-unknown':'no-badge',count};
  });
  return {status:'ok',summary};
}

// Both local review and explicit automatic pairing recheck identity before opening.
async function readUnread(origin,jid,count,senders,anchor){
  const refused=status=>({status});
  if(location.origin!==origin||window.top!==window||document.activeElement?.isContentEditable)
    return refused('not-ready');
  if(!anchor){
    if(!Number.isInteger(count)||count<1||count>100)return refused('unsupported-count');
    const panes=document.querySelectorAll('#pane-side');
    if(panes.length!==1)return refused('no-sidebar');
    const rows=[...panes[0].querySelectorAll('[role="row"],[role="listitem"]')].filter(row=>{
      if(row.closest('[hidden],[aria-hidden="true"]')||!row.getClientRects().length)return false;
      const id=row.getAttribute('data-jid')||row.getAttribute('data-id');
      return id===jid;
    });
    if(rows.length!==1)return refused('ambiguous');
    const badges=[...rows[0].querySelectorAll('[aria-label]')].filter(node=>/unread/i.test(node.ariaLabel));
    if(badges.length!==1||Number(/^(\d+) unread messages?$/i.exec(badges[0].ariaLabel)?.[1])!==count)
      return refused('count-changed');
    if(document.querySelector('#main [contenteditable="true"]')?.textContent.trim())return refused('draft-present');
    rows[0].click();
  }
  for(let attempt=0;attempt<25;attempt++){
    await new Promise(resolve=>setTimeout(resolve,160));
    const root=document.querySelector('#main');
    if(!root||document.querySelectorAll('#main').length!==1){
      if(anchor)return refused('history-gap');
      continue;
    }
    let nodes;
    if(anchor){
      const all=[...root.querySelectorAll('[data-id]')];
      const pos=all.findIndex(n=>n.dataset.id==='false_'+jid+'_'+anchor.message+'_'+anchor.sender);
      if(pos<0)return refused('history-gap');
      nodes=all.slice(pos+1);
      if(!nodes.length)return refused('idle');
      if(nodes.length>100)return refused('history-gap');
    }else{
      const marks=root.querySelectorAll('[data-testid="unread-divider"],[data-testid="unread-msgs"],[role="separator"]');
      const dividers=[...marks].filter(n=>Number(/^(\d+) unread messages?$/i.exec(n.textContent.trim())?.[1])===count);
      if(dividers.length!==1)continue;
      nodes=[...root.querySelectorAll('[data-id]')].filter(n=>
        dividers[0].compareDocumentPosition(n)&Node.DOCUMENT_POSITION_FOLLOWING);
      if(nodes.length!==count)continue;
    }
    const texts=[],messages=[],seen=new Set();
    for(const node of nodes){
      const id=/^false_([^_]+)_([a-zA-Z0-9-]+)_([^_]+)$/.exec(node.dataset.id);
      if(!id||id[1]!==jid||seen.has(id[2])||!senders.includes(id[3]))return refused('identity-mismatch');
      seen.add(id[2]);
      if(node.querySelector('[data-testid="read-more"],[data-testid="read-more-button"],[aria-expanded="false"],button,[role="button"]'))
        return refused('expand-or-review');
      const parts=node.querySelectorAll('[data-pre-plain-text] span.selectable-text');
      if(parts.length!==1||!parts[0].getClientRects().length)return refused('unsupported-content');
      const part=parts[0].cloneNode(true);
      for(const br of part.querySelectorAll('br'))br.replaceWith('\n');
      for(const img of part.querySelectorAll('img[alt]'))img.replaceWith(img.alt);
      const body=part.textContent;
      if(!body.trim()||body.length>65536||texts.reduce((n,t)=>n+t.length,0)+body.length>250000)
        return refused('size-limit');
      texts.push(body);
      messages.push({message:id[2],sender:id[3],text:body});
    }
    return {status:'matched',texts,messages,jid};
  }
  return refused('incomplete-history');
}

// Attended DEV check. A user-provided reference binds the exact title, sender
// and one short text. No discovery by title alone and no persistent sender grant.
async function attendedUnread(origin,reference){
  const fail=status=>({status});
  if(location.origin!==origin||top!==window||!/^[0-9a-f]{64}$/.test(reference))return fail('denied');
  const clean=value=>value?.replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069]/g,'').trim();
  const digest=async value=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
    new TextEncoder().encode(value))),n=>n.toString(16).padStart(2,'0')).join('');
  const pick=()=>{
    const panes=document.querySelectorAll('#pane-side');
    if(panes.length!==1||document.activeElement?.isContentEditable||
       document.querySelector('#main [contenteditable="true"]')?.textContent.trim())return;
    const rows=[...new Set([...panes[0].querySelectorAll('[role=row],[role=listitem]')]
      .map(r=>r.closest('[role=listitem]')||r))].filter(r=>r.getClientRects().length&&
        !r.closest('[hidden],[aria-hidden=true]')&&clean(r.querySelector('span[title],[dir=auto][title]')?.title)==='Abit');
    if(rows.length!==1)return;
    const row=rows[0];
    const badges=[...row.querySelectorAll('[aria-label]')].filter(el=>/unread/i.test(el.ariaLabel));
    if(badges.length!==1||!/^1 unread messages?$/i.test(badges[0].ariaLabel.trim()))return;
    const lines=clean(row.innerText).split(/\r?\n/).map(clean);
    const preview=lines.join(' ').match(/\+([0-9 ()-]{7,24})\s*:\s*(.+)$/u);
    if(!preview)return;
    const number=preview[1].replace(/\D/g,'');
    const text=preview[2].replace(/\s+1$/,'').trim();
    if(!text||text.length>512||!/^\d{8,15}$/.test(number))return;
    return {row,number,text,raw:row.dataset.jid||row.dataset.id||''};
  };
  const selected=pick();
  if(!selected)return fail('row-unavailable');
  const {row,number,text,raw}=selected;
  if(await digest(JSON.stringify(['Abit',number,text]))!==reference)return fail('preview-changed');
  const now=pick();
  if(now?.row!==row||now.text!==text||now.number!==number||now.raw!==raw)return fail('row-changed');
  if(raw&&/@(c\.us|lid|s\.whatsapp\.net)/.test(raw))return fail('not-group');
  const selectedId=raw.match(/(?:^|_)([0-9-]+@g\.us)(?:_|$)/)?.[1];
  const target=row.querySelector('span[title],[dir=auto][title]');
  target.dispatchEvent(new MouseEvent('mousedown',{bubbles:true,button:0,buttons:1,view:window}));
  if(target.isConnected)target.click();
  for(let attempt=0;attempt<40;attempt++){
    await new Promise(resolve=>setTimeout(resolve,175));
    const root=document.querySelector('#main');
    if(!root||document.querySelectorAll('#main').length!==1||
       ![...root.querySelectorAll('header span[title],header [dir=auto][title]')].some(n=>clean(n.title)==='Abit'))continue;
    const nodes=[...root.querySelectorAll('[data-id]')].filter(n=>/^(true|false)_/.test(n.dataset.id));
    const last=nodes.at(-1);
    const match=/^false_([0-9-]+@g\.us)_([a-zA-Z0-9-]+)_([0-9]+)@(c\.us|s\.whatsapp\.net|lid)$/.exec(last?.dataset.id);
    if(!match||selectedId&&match[1]!==selectedId||!last.getClientRects().length)continue;
    const dividers=[...root.querySelectorAll('[data-testid="unread-divider"],[data-testid="unread-msgs"],[role="separator"]')]
      .filter(n=>/^\d+ unread messages?$/i.test(clean(n.textContent)));
    if(dividers.length&&(dividers.length!==1||!/^1 unread messages?$/i.test(clean(dividers[0].textContent))||
       nodes.filter(n=>dividers[0].compareDocumentPosition(n)&Node.DOCUMENT_POSITION_FOLLOWING).length!==1))continue;
    const parts=last.querySelectorAll('[data-pre-plain-text] span.selectable-text');
    if(parts.length!==1||!parts[0].getClientRects().length||
       last.querySelector('[data-testid*="read-more"],[aria-expanded="false"],[data-testid*="quoted"]'))continue;
    const pre=clean(parts[0].closest('[data-pre-plain-text]').dataset.prePlainText);
    if(match[4]==='lid'?pre.replace(/^.*\]/,'').replace(/\D/g,'')!==number:match[3]!==number)continue;
    const body=clean(parts[0].innerText);
    if(body!==text)continue;
    return {status:'matched',body,number};
  }
  return fail('thread-unverified');
}

async function bind(tab){
  if(new URL(tab.url).origin!==CHAT)return badge('STOP');
  const {pending,bound}=await chrome.storage.session.get(['pending','bound']);
  if(!pending||pending.until<Date.now()){
    if(bound&&bound.until>Date.now())return badge('DEV');
    const [probe]=await chrome.scripting.executeScript({target:{tabId:tab.id},func:unreadGroups,args:[CHAT,null]});
    const counts=probe?.result;
    if(counts?.status!=='layout')return badge('WAIT');
    await chrome.action.setTitle({tabId:tab.id,title:'Layout only · '+counts.rows+' rows · '+counts.groups+
      ' exact group IDs · '+counts.unread+' readable unread badges · No messages accessed'});
    await badge(counts.groups?'G'+Math.min(999,counts.unread):'NOID');
    return counts;
  }
  const [frame]=await chrome.scripting.executeScript({target:{tabId:tab.id},func:pending.sidebar?unreadGroups:collect,
    args:pending.sidebar?[CHAT,pending.groups]:[CHAT,pending.chat,pending.senders,true,[]]});
  if(frame.result?.status!=='ok'||!frame.documentId) return badge('CHECK');
  await chrome.storage.session.set({bound:{...pending,tabId:tab.id,documentId:frame.documentId,
    known:frame.result.ids||[],until:Date.now()+30*60*1000},pending:null});
  await chrome.action.setTitle({tabId:tab.id,title:'ABiT Remote DEV paired'});
  await badge('DEV');
}
chrome.action.onClicked.addListener(tab=>bind(tab).catch(()=>badge('ERR')));

async function handle(req,sender){
  if(sender.origin!==DASHBOARD || sender.frameId!==0 || !sender.tab ||
      !/^[a-f0-9-]{36}$/.test(req.nonce)) return {status:'denied'};
  const dashboard=sender.documentId;
  if(req.op==='arm'){
    if(typeof req.chat!=='string'||!Array.isArray(req.senders)) return {status:'denied'};
    if(req.sidebar&&(!Array.isArray(req.groups)||!req.groups.length||req.groups.length>30))return {status:'denied'};
    await chrome.storage.session.set({bound:null,pending:{dashboard,nonce:req.nonce,chat:req.chat,
      attended:req.sidebar===true&&!req.auto&&req.groups?.length===1&&req.groups[0].label==='Abit'&&/^[0-9a-f]{64}$/.test(req.reference)?req.reference:null,
      sidebar:req.sidebar===true,auto:req.sidebar===true&&req.auto===true,groups:req.groups,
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
  if(req.op==='attended'&&b.attended){
    await chrome.storage.session.remove('bound');
    await badge('');
    const [frame]=await chrome.scripting.executeScript({target:{tabId:b.tabId,documentIds:[b.documentId]},
      func:attendedUnread,args:[CHAT,b.attended]});
    return frame?.result||{status:'thread-unverified'};
  }
  if(req.op==='ack' && req.ticket && req.ticket===b.ticket){
    await chrome.storage.session.set({bound:{...b,known:b.next,ticket:null,next:null}});
    return {status:'ack'};
  }
  if(b.sidebar&&Number.isInteger(req.index)&&(b.auto?['auto-read','follow'].includes(req.op):
    req.op==='read-unread'&&req.confirmed===true)){
    const group=b.groups[req.index];
    if(!group||!group.jid)return {status:'denied'};
    if(req.op==='follow'&&!req.anchor?.message)return {status:'denied'};
    const [frame]=await chrome.scripting.executeScript({target:{tabId:b.tabId,documentIds:[b.documentId]},
      func:readUnread,args:[CHAT,group.jid,req.count??null,b.senders,req.op==='follow'?req.anchor:null]});
    const current=(await chrome.storage.session.get('bound')).bound;
    if(current?.nonce!==b.nonce||current.until<=Date.now())return {status:'stopped'};
    const result=frame.result;
    if(result?.status!=='matched')return result;
    return b.auto?{status:'matched',jid:result.jid,messages:result.messages}:{status:'matched',texts:result.texts};
  }
  if(req.op!=='poll') return {status:'denied'};
  if(b.sidebar){
    const [frame]=await chrome.scripting.executeScript({target:{tabId:b.tabId,documentIds:[b.documentId]},
      func:unreadGroups,args:[CHAT,b.groups]});
    return frame.result;
  }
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
