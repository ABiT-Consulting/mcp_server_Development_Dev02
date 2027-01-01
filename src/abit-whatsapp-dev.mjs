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

// One explicitly configured DEV account and chat. No background writes, no WhatsApp outbox.
export function createWhatsAppDev(service,options){
  const config=scope.parse(options.scope);
  const ai=options.handoff?chatGPTHandoff({...options.handoff,runtimeDirectory:options.runtimeDirectory}):null;
  if(options.erpFile)options.erp=privateERPConfig(options.erpFile);
  const task=options.erp?.token?erpDevTasks(options.erp):null;
  const chat=hash(config.chat),generation=randomUUID(),tab=randomUUID(),account=hash(config.account);
  const inbox=new SimulationInbox({owner:config.owner,device:config.device,account,tab,generation,
    chats:[chat],senders:config.senders.map(hash)});
  const bridge=new WhatsAppSimulationBridge(service,inbox);
  const reviews=new Map();
  const submit=process.env.NODE_ENV==='test'?options.testSubmit:undefined;
  let active=null, cursor=0;
  function valid(lease){
    return active===lease&&!lease.controller.signal.aborted&&Date.now()<lease.until&&Date.now()<lease.heartbeat;
  }
  function enqueue(ctx,lease,seq){
    if(!ai||reviews.has(seq))return;
    if(lease.waiting.size>=30){reviews.set(seq,{kind:'escalate',state:'queue full'});return;}
    lease.waiting.add(seq);
    reviews.set(seq,{kind:'queued'});
    lease.chain=lease.chain.then(async()=>{
      if(!valid(lease))return;
      const item=inbox.read(chat,seq-1,1).items[0];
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
        const eventKey=JSON.stringify([config.owner,config.device,account,chat,item.message]);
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
  function status(){
    const monitoring=!!active?.sidebar;
    const watches=config.groups.map(({label},index)=>({label,...active?.last?.[index]}));
    const page=inbox.read(chat,Math.max(0,cursor-30),30);
    return {device:config.device,providers:{ai:!!ai,erp:!!task},monitoring,watches,active:!!active,total:page.total,items:page.items.map(m=>({
      seq:m.seq,body:m.body,...reviews.get(m.seq)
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
        active={sidebar,session:ctx.sessionId,nonce:randomUUID(),until:Math.min(ctx.expiresAt??Infinity,Date.now()+30*60*1000),
          waiting:new Set(),chain:Promise.resolve(),controller:new AbortController()};
        return {...status(),nonce:active.nonce,groups:sidebar?config.groups:[],extension:config.extension,chat:config.chat,senders:config.senders};
      }
      if(!active||active.session!==ctx.sessionId||active.nonce!==body.nonce)throw new Error('Pair again');
      const lease=active;
      if(active.sidebar){
        if(body.op==='check-unread'){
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
        return status();
      }
      if(body.op==='capture'){
        lease.heartbeat=Date.now()+30000;
        clearTimeout(lease.timer);
        lease.timer=setTimeout(()=>{if(active===lease)stop();},30000);
        lease.timer.unref();
        const batch=z.array(message).max(20).parse(body.messages);
        const added=[];
        for(const m of batch){
          const result=inbox.receive({...m,account,tab,generation,chat,sender:hash(m.sender),outgoing:false});
          if(result==='recorded') added.push(++cursor);
          else if(result!=='duplicate'){stop();throw new Error('Capture refused');}
        }
        for(const seq of added)enqueue(ctx,lease,seq);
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
