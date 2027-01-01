import {createHash} from 'node:crypto';
import {z} from 'zod';

const identifier=z.string().regex(/^[A-Za-z0-9_-]{1,100}$/);
const sensitive=/\b(?:otp|password|passcode|api[ _-]?key|secret|authorization|bearer|pin code)\b|\b\d{4,8}\b|sk-[\w-]+/i;

async function request(fetcher,url,headers,body,signal) {
  signal?.throwIfAborted();
  const timeout=AbortSignal.timeout(12000);
  const response=await fetcher(url,{
    method:body?'POST':'GET',headers:{...headers,Accept:'application/json','Content-Type':'application/json'},
    redirect:'error',signal:signal?AbortSignal.any([signal,timeout]):timeout,
    ...(body?{body:JSON.stringify(body)}:{})
  });
  if (!response.ok) throw new Error('Provider unavailable');
  return response.json();
}

// Permit only loopback or dedicated development sites. Never accept a URL from the model or chat.
export function erpDevTasks({origin,token,project,fetcher=fetch}) {
  const url=new URL(origin);
  if(url.origin!==origin || !(url.hostname==='127.0.0.1' ||
    (url.protocol==='https:' && /^dev-[a-z0-9-]+\.abit\.ai$/.test(url.hostname))) || !token)
    throw new Error('Dedicated ERP DEV origin required');
  identifier.parse(project);
  const base=origin+'/api/resource/Task';
  return async ({eventKey,subject,create=false,signal})=>{
    const call=(suffix,body)=>request(fetcher,base+suffix,{Authorization:'token '+token},body,signal);
    const ref=createHash('sha256').update(z.string().min(1).parse(eventKey)).digest('hex');
    const query=new URLSearchParams({filters:JSON.stringify([['custom_abit_event_id','=',ref],['project','=',project]]),
      fields:'["name"]',limit_page_length:'2'});
    const find=async()=>{
      const {data}=await call('?'+query);
      if(!Array.isArray(data)||data.length>1) throw new Error('Ambiguous lookup');
      return data.length?identifier.parse(data[0].name):null;
    };
    let name=await find();
    if(!name && !create) return {state:'pending_review'};
    if(!name){
      signal?.throwIfAborted();
      const title=z.string().trim().min(1).max(120).parse(subject);
      if(/[<>]/.test(title)||sensitive.test(title)) throw new Error('Unsafe subject');
      try {
        const result=await call('',{subject:title,project,custom_abit_event_id:ref});
        name=identifier.parse(result.data.name);
      } catch {
        // Reconcile a lost receipt by lookup only. DEV must enforce uniqueness on the event field.
        try { name=await find(); } catch { return {state:'uncertain'}; }
        if(!name) return {state:'uncertain'};
      }
    }
    let data;
    try { ({data}=await call('/'+encodeURIComponent(name))); }
    catch { return {state:'uncertain'}; }
    if(data.name!==name||data.project!==project||data.custom_abit_event_id!==ref)
      throw new Error('ERP receipt mismatch');
    return {state:'verified',task:name};
  };
}
