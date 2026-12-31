import {privateERPConfig} from '../src/abit-whatsapp-handoff.mjs';
import {erpDevTasks} from '../src/abit-whatsapp-adapters.mjs';
const file='.runtime/wa-erp-dev.json';
const {origin,project,token}=privateERPConfig(file);
const user='wa-review@abit.example.test';
const headers={Authorization:'token '+token};
const get=async path=>{
  const r=await fetch(origin+'/api/'+path,{headers,redirect:'error',signal:AbortSignal.timeout(8000)});
  if(!r.ok)throw Error('DEV access failed: HTTP '+r.status);
  return r.json();
};
if((await get('method/frappe.auth.get_logged_user')).message!==user)throw Error('Wrong DEV identity');
const other=await get('resource/Task?limit_page_length=1&filters='+encodeURIComponent(JSON.stringify([['owner','!=',user]])));
if(other.data.length)throw Error('Unexpected cross-owner access');
console.log('Verified dedicated identity and cross-owner isolation');
let posts=0;
const run=erpDevTasks({origin,project,token,fetcher:async(url,options)=>{
  if(options.method==='POST')posts++;
  const result=await fetch(url,options);
  if(!result.ok)console.log('Task API',options.method,result.status,(await result.clone().json().catch(()=>({}))).exc_type);
  return result;
}});
const input={eventKey:'abit-whatsapp-qa-fixed-v1',subject:'ABiT WhatsApp DEV synthetic receipt check',create:true};
const first=await run(input);
if(first.state!=='verified')throw Error('DEV receipt not verified');
const second=await run(input);
if(first.task!==second.task||posts>1)throw Error('Unexpected duplicate');
console.log('Verified DEV task and duplicate prevention',first.task,'new POST count',posts);
