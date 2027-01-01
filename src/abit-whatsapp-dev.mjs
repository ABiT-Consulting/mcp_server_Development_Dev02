import {automaticReview} from './abit-whatsapp-submit.mjs';
import {z} from 'zod';
import {randomUUID,createHash} from 'node:crypto';
import {SimulationInbox} from './abit-whatsapp-store.mjs';
import {WhatsAppSimulationBridge} from './abit-whatsapp-bridge.mjs';
import {chatGPTHandoff,privateERPConfig} from './abit-whatsapp-handoff.mjs';
import {erpDevTasks} from './abit-whatsapp-adapters.mjs';

const jid=z.string().regex(/^[0-9-]{1,35}@(c\.us|g\.us|lid|s\.whatsapp\.net)$/);
const groups=z.array(z.object({
  jid:z.string().regex(/^[0-9-]{1,35}@g\.us$/),
  label:z.string().trim().min(1).max(100)
}).strict()).max(30).refine(items=>['jid','label'].every(key=>new Set(items.map(item=>item[key])).size===items.length));
const scope=z.object({owner:z.string().min(1),device:z.string().min(1),account:z.string().min(1),
  groups:groups.default([]),chat:jid,senders:z.array(jid).min(1).max(50),extension:z.string().regex(/^[a-p]{32}$/)}).strict();
const message=z.object({message:z.string().regex(/^[a-zA-Z0-9-]{1,80}$/),sender:jid,
  text:z.string().trim().min(1).max(2048)}).strict();
const hash=s=>createHash('sha256').update(s).digest('hex');

// One explicitly configured DEV account and allowlisted chats. No outbound WhatsApp writes, no WhatsApp outbox.
export function createWhatsAppDev(service,options){
  const config=scope.parse(options.scope);
  const ai=options.handoff?chatGPTHandoff({...options.handoff,runtimeDirectory:options.runtimeDirectory}):null;
  if(options.erpFile)options.erp=privateERPConfig(options.erpFile);
  const task=options.erp?.token?erpDevTasks(options.erp):null;
  const chat=hash(config.chat),generation=randomUUID(),tab=randomUUID(),account=hash(config.account);
  const labels=new Map(config.groups.map(g=>[hash(g.jid),g.label]));
  const inbox=new SimulationInbox({owner:config.owner,device:config.device,account,tab,generation,
    chats:[...new Set([chat,...labels.keys()])],senders:config.senders.map(hash)});
  const bridge=new WhatsAppSimulationBridge(service,inbox);
  const reviews=new Map();
  const submit=process.env.NODE_ENV==='test'?options.testSubmit:undefined;
  let active=null;
  function valid(lease){
    return active===lease&&!lease.controller.signal.aborted&&Date.now()<lease.until&&Date.now()<lease.heartbeat;
  }
  function enqueue(ctx,lease,seq,source){
    if(!ai||reviews.has(seq))return;
    if(lease.waiting.size>=(lease.auto?100:30)){reviews.set(seq,{kind:'escalate',state:'queue full'});return;}
    lease.waiting.add(seq);
    reviews.set(seq,{kind:'queued'});
    lease.chain=lease.chain.then(async()=>{
      if(!valid(lease))return;
      const item=inbox.read(source,seq-1,1).items[0];
      if(!item||item.seq!==seq)throw Error('Missing event');
      await bridge.access(ctx,config.device,()=>{});
      if(!valid(lease))return;
      reviews.set(seq,{kind:'reviewing'});
      const result=await automaticReview(ai,item.body,lease.controller.signal,submit);
      if(!valid(lease))return;
      await bridge.access(ctx,config.device,async()=>{
        if(!valid(lease))return;
        reviews.set(seq,result);
        // Only the pinned, owner-scoped DEV account can automatically create a QA task.
        if(result.kind!=='task'||!task||(!options.erpFile&&!(submit&&options.erp?.fetcher)))return;
        const eventKey=JSON.stringify([config.owner,config.device,account,source,item.message]);
        reviews.set(seq,{...result,state:'checking receipt'});
        try{
          const receipt=await task({eventKey,subject:result.subject,create:true,signal:lease.controller.signal});
          reviews.set(seq,{...result,...receipt});
        }catch{reviews.set(seq,{...result,state:'uncertain'});}
      });
    }).catch(()=>{
      if(valid(lease))reviews.set(seq,{kind:'escalate',state:'review failed'});
    }).finally(()=>{
      lease.waiting.delete(seq);
      if(['queued','reviewing'].includes(reviews.get(seq)?.kind))reviews.set(seq,{kind:'cancelled'});
    });
  }
  function stop(){
    const previous=active;
    active=null;
    if(!previous)return;
    clearTimeout(previous.timer);
    previous.controller.abort();
    for(const seq of previous.waiting){
      if(['queued','reviewing'].includes(reviews.get(seq)?.kind))reviews.set(seq,{kind:'cancelled'});
    }
  }
  function visible(ctx){return ctx.userId===config.owner && !!ctx.sessionId;}
  function tail(index,batch){
    const {message,sender}=batch.at(-1);
    return {index,anchor:{message,sender}};
  }
  function groupMessages(body,group){
    if(body.jid!==group.jid)throw Error('Group mismatch');
    const batch=z.array(message.extend({text:z.string().trim().min(1).max(65536)})).min(1).max(100).parse(body.messages);
    if(new Set(batch.map(m=>m.message)).size!==batch.length||batch.reduce((n,m)=>n+m.text.length,0)>250000)
      throw Error('Invalid group batch');
    return batch;
  }
  function heartbeat(lease){
    lease.heartbeat=Date.now()+30000;
    clearTimeout(lease.timer);
    lease.timer=setTimeout(()=>{if(active===lease)stop();},30000);
    lease.timer.unref();
  }
  function capture(ctx,lease,source,batch){
    const events=batch.map(m=>({...m,account,tab,generation,chat:source,sender:hash(m.sender),outgoing:false}));
    const added=inbox.receiveBatch(events);
    for(const seq of added)enqueue(ctx,lease,seq,source);
    return added.length;
  }
  function status(){
    const monitoring=!!active?.sidebar;
    const watches=config.groups.map(({label},index)=>({label,...active?.last?.[index],review:active?.notes?.[index]}));
    const page=inbox.latest();
    return {device:config.device,providers:{ai:!!ai,erp:!!task},monitoring,watches,auto:!!active?.auto,active:!!active,total:page.total,items:page.items.map(m=>({
      seq:m.seq,group:labels.get(m.chat),body:m.body,...reviews.get(m.seq)
    }))};
  }
  async function action(ctx,body){
    if(!visible(ctx)) throw new Error('Unavailable');
    return bridge.access(ctx,config.device,async()=>{
      if(active && active.until<Date.now())stop();
      if(body.op==='status')return status();
      if(body.op==='pause'){stop();return status();}

      if(body.op==='pair'){
        stop();
        const sidebar=body.sidebar===true;
        if(sidebar&&!config.groups.length)throw new Error('No groups');
        const auto=sidebar&&body.auto===true;
        if(auto&&!ai)throw Error('Handoff required');
        active={sidebar,auto,next:0,notes:[],seen:[],session:ctx.sessionId,nonce:randomUUID(),until:Math.min(ctx.expiresAt??Infinity,Date.now()+30*60*1000),
          waiting:new Set(),chain:Promise.resolve(),controller:new AbortController()};
        return {...status(),nonce:active.nonce,groups:sidebar?config.groups:[],extension:config.extension,chat:config.chat,senders:config.senders};
      }
      if(!active||active.session!==ctx.sessionId||active.nonce!==body.nonce)throw new Error('Pair again');
      const lease=active;
      if(active.sidebar){
        if(body.op==='follow'&&lease.auto&&valid(lease)&&lease.tail&&body.index===lease.tail.index){
          const {index,anchor}=lease.tail;
          if(body.message!==anchor.message)throw Error('Stale cursor');
          const batch=groupMessages(body,config.groups[index]);
          if(lease.waiting.size+batch.length+(lease.offer?.count||0)>100){
            if(lease.offer)lease.seen[lease.offer.index]=null;
            lease.offer=null;
            return {...status(),defer:true};
          }
          const added=capture(ctx,lease,hash(body.jid),batch);
          lease.notes[index]=added+' new while open';
          lease.tail=tail(index,batch);
          return status();
        }
        if(body.op==='group-batch'&&lease.auto){
          const offer=lease.offer;
          if(!valid(lease)||!offer||offer.ticket!==body.ticket||offer.index!==body.index)
            throw Error('Expired group selection');
          lease.offer=null;
          lease.tail=null;
          const {index,count}=offer;
          const group=config.groups[index];
          if(body.refused===true){
            if(body.retry===true)lease.seen[index]=null;
            lease.notes[index]=body.retry===true?'Waiting for tab':'Incomplete or unsupported · review locally';
            return status();
          }
          const batch=groupMessages(body,group);
          if(batch.length!==count)throw Error('Incomplete batch');
          lease.tail=tail(index,batch);
          const added=capture(ctx,lease,hash(group.jid),batch);
          lease.notes[index]=added+' new of '+count+' verified';
          return status();
        }
        if(body.op==='check-unread'&&!lease.auto){
          const index=z.number().int().nonnegative().parse(body.index);
          const group=lease.last?.[index];
          if(!group?.verified||group.state!=='unread'||group.count!==body.count||group.count>100)
            throw new Error('Unread selection changed');
          return {index,count:group.count};
        }
        if(body.op!=='observe')throw new Error('Read only');
        const snapshot=z.array(z.object({index:z.number().int(),verified:z.boolean().optional(),
          state:z.enum(['not-visible','ambiguous','unread','unread-unknown','no-badge']),
          count:z.number().int().min(1).max(99999).nullish()
        }).strict()).length(config.groups.length).parse(body.summary);
        active.last=snapshot.map((item,index)=>{
          if(item.index!==index||(item.state==='unread')!==Boolean(item.count))throw new Error('Invalid badge');
          const old=lease.last?.[index];
          const changed=old && (item.state!==old.state||item.count!==old.count||item.verified!==old.verified);
          return {...item,changes:(old?.changes||0)+(changed?1:0)};
        });
        if(!lease.auto)return status();
        heartbeat(lease);
        lease.offer=null;
        for(const g of lease.last){
          if(g.state==='no-badge'||g.count!==lease.seen[g.index])lease.seen[g.index]=null;
        }
        for(let offset=0;offset<snapshot.length;offset++){
          const index=(lease.next+offset)%snapshot.length;
          const g=lease.last[index];
          if(!g.verified||g.state!=='unread'||g.count>100||lease.seen[index]===g.count)continue;
          if(lease.waiting.size+g.count>100){lease.notes[index]='Waiting for capacity';continue;}
          lease.seen[index]=g.count;
          lease.next=(index+1)%snapshot.length;
          lease.offer={index,count:g.count,ticket:randomUUID()};
          lease.notes[index]='Reading';
          break;
        }
        return {...status(),offer:lease.offer,tail:lease.tail};
      }
      if(body.op==='capture'){
        heartbeat(lease);
        const batch=z.array(message).max(20).parse(body.messages);
        try{capture(ctx,lease,chat,batch);}catch(error){stop();throw error;}
        return status();
      }
      // External review, response-import and message-send requests are never accepted.
      throw new Error('Unsupported operation');
    });
  }
  return {bridge,visible,endSession:id=>{if(active?.session===id)stop();},close:()=>{stop();inbox.close();},install(api){
    api.post('/whatsapp/dev',async(req,res)=>{
      try{
        if(!req.abitPrincipal.sessionId||req.headers['x-abit-session']!==req.abitPrincipal.sessionId)
          throw new Error('Invalid session');
        res.json(await action(req.abitPrincipal,req.body));
      }catch{res.status(409).json({error:{code:'WA_DEV_BLOCKED',message:'Request blocked. Check access, pairing or provider availability.'}});}
    });
  }};
}
