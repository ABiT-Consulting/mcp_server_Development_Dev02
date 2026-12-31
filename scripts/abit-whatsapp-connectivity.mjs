// Read-only reachability, never reuse a browser profile or pass credentials to public endpoints.
import {chromium} from 'playwright';

async function probe(name, fn){
  try{console.log(name, JSON.stringify(await fn()));}
  catch(error){ console.log(name,'unavailable',error.cause?.code||error.name); }
}
async function get(url){
  const response=await fetch(url,{redirect:'error',signal:AbortSignal.timeout(10000)});
  return {status:response.status,data:await response.json().catch(()=>null)};
}
await probe('openai',async()=>{
  const {status,data}=await get('https://api.openai.com/v1/models');
  return {status,authenticationRequired:status===401&&Boolean(data?.error)};
});
await probe('frappe-dev',async()=>{
  const base='http://127.0.0.1:18089/api/';
  const ping=await get(base+'method/ping');
  if(ping.data?.message!=='pong')return {status:ping.status,pong:false};
  const tasks=await get(base+'resource/Task?fields=%5B%22name%22%5D&limit_page_length=1&filters='+encodeURIComponent('[["name","=","ABIT-QA-CONNECTIVITY-NONRECORD"]]'));
  return {status:ping.status,pong:true,taskStatus:tasks.status,taskList:Array.isArray(tasks.data?.data)};
});
await probe('whatsapp-web',async()=>{
  const browser=await chromium.launch({headless:true});
  try{
    const page=await browser.newPage({locale:'en-US'});
    const response=await page.goto('https://web.whatsapp.com/',{waitUntil:'domcontentloaded',timeout:30000});
    const login=await page.getByText(/scan.*QR|log in with phone number|steps to log in/i).first()
      .waitFor({state:'visible',timeout:20000}).then(()=>true,()=>false);
    return {status:response.status(),expectedOrigin:new URL(page.url()).origin==='https://web.whatsapp.com',
      login,sidebar:await page.locator('#pane-side').count(),titleMatch:/WhatsApp/.test(await page.title())};
  }finally{await browser.close();}
});
