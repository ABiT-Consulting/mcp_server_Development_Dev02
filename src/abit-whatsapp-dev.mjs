import {z} from 'zod';
import {randomUUID,createHash} from 'node:crypto';
import {SimulationInbox} from './abit-whatsapp-store.mjs';
import {WhatsAppSimulationBridge} from './abit-whatsapp-bridge.mjs';
import {openAIReviews,erpDevTasks} from './abit-whatsapp-adapters.mjs';

const jid=z.string().regex(/^[0-9-]{1,35}@(c\.us|g\.us|lid|s\.whatsapp\.net)$/);
const scope=z.object({owner:z.string().min(1),device:z.string().min(1),account:z.string().min(1),
  chat:jid,senders:z.array(jid).min(1).max(50),extension:z.string().regex(/^[a-p]{32}$/)}).strict();
const message=z.object({message:z.string().regex(/^[a-zA-Z0-9-]{1,80}$/),sender:jid,
  text:z.string().trim().min(1).max(2048)}).strict();
const hash=s=>createHash('sha256').update(s).digest('hex');

// One explicitly configured DEV account and chat. No background writes, no WhatsApp outbox.
export function createWhatsAppDev(service,options){
  const config=scope.parse(options.scope);
  const ai=openAIReviews(options.openai), task=erpDevTasks(options.erp);
  const chat=hash(config.chat),generation=randomUUID(),tab=randomUUID(),account=hash(config.account);
  const inbox=new SimulationInbox({owner:config.owner,device:config.device,account,tab,generation,
    chats:[chat],senders:config.senders.map(hash)});
  const bridge=new WhatsAppSimulationBridge(service,inbox);
  const reviews=new Map();
  let active=null, busy=false, cursor=0;
  function stop(){active=null;}
  function visible(ctx){return ctx.userId===config.owner && !!ctx.sessionId;}
  function status(){
    const page=inbox.read(chat,Math.max(0,cursor-30),30);
    return {device:config.device,active:!!active,total:page.total,items:page.items.map(m=>({
      seq:m.seq,body:m.body,...reviews.get(m.seq)
    }))};
  }
  async function action(ctx,body){
    if(!visible(ctx)) throw new Error('Unavailable');
    return bridge.access(ctx,config.device,async()=>{
      if(active && active.until<Date.now())stop();
      if(body.op==='status')return status();
      if(body.op==='pause'){stop();return status();}
      if(busy && body.op!=='capture')throw new Error('Busy');
      if(body.op==='pair'){
        active={session:ctx.sessionId,nonce:randomUUID(),until:Date.now()+30*60*1000};
        return {...status(),nonce:active.nonce,extension:config.extension,chat:config.chat,senders:config.senders};
      }
      if(!active||active.session!==ctx.sessionId||active.nonce!==body.nonce)throw new Error('Pair again');
      const lease=active;
      if(body.op==='capture'){
        const batch=z.array(message).max(20).parse(body.messages);
        const added=[];
        for(const m of batch){
          const result=inbox.receive({...m,account,tab,generation,chat,sender:hash(m.sender),outgoing:false});
          if(result==='recorded') added.push(++cursor);
          else if(result!=='duplicate'){stop();throw new Error('Capture refused');}
        }
        return {...status(),added};
      }
      const seq=z.number().int().positive().safe().parse(body.seq);
      const item=inbox.read(chat,seq-1,1).items[0];
      if(!item||item.seq!==seq||seq<=cursor-30)throw new Error('Unknown event');
      busy=true;
      try{
        const previous=reviews.get(seq);
        if(body.op==='review'&&!previous){
          const result=await ai(item.body);
          if(active===lease&&lease.until>Date.now())reviews.set(seq,result);
        }else if(body.op==='task'&&previous?.kind==='task'&&!previous.task){
          const eventKey=JSON.stringify([config.owner,config.device,account,chat,item.message]);
          // If a write loses its receipt, future requests for this event are lookup-only.
          reviews.set(seq,{...previous,state:'uncertain'});
          const receipt=await task({eventKey,subject:previous.subject,create:previous.state!=='uncertain'});
          reviews.set(seq,{...previous,...receipt,state:receipt.task?'verified':'uncertain'});
        }else throw new Error('Invalid action');
        return status();
      }finally{busy=false;}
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
