'use strict';
const el=id=>document.getElementById(id);
const apiPrefix=location.pathname==='/staff/attended'?'/staff/api':'/api';
let me,active=null,frame=null,busy=false,revision=0,switching=false;
const status=s=>el('status').textContent=s;
function checkSession(response){
  if(apiPrefix==='/staff/api'&&response.status===401){
    me=null;
    clear('Session expired. Sign in again to request access.');
    location.replace('/login?returnTo=%2Fattended');
    throw Error('Sign in required');
  }
}
async function call(action,body){const res=await fetch(apiPrefix+'/attended/'+action,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':me.csrf,'X-ABiT-Session':me.sessionId},body:JSON.stringify(body),cache:'no-store'});checkSession(res);const data=await res.json();if(!res.ok)throw Error(data.error?.code||'REQUEST_FAILED');return data;}
function hideFrame(){frame=null;el('screen').hidden=true;el('screen').removeAttribute('src');}
function clear(message){revision++;active=null;switching=false;el('monitors').hidden=true;hideFrame();el('screen').hidden=true;el('screen').removeAttribute('src');el('stop').disabled=true;el('send').disabled=false;status(message);}
async function tick(){if(!active||busy||switching)return;busy=true;const own=active,v=revision;try{const data=await call('status',own);if(v!==revision)return;if(!['pending','active'].includes(data.state)){clear('Session '+data.state);return;}if(switching)return;if(data.state==='pending'){status('Waiting for local approval…');return;}const count=data.monitors||1,selected=data.monitor||0;const select=el('monitor');if(select.options.length!==count){select.replaceChildren(...Array.from({length:count},(_,i)=>new Option('Screen '+(i+1),String(i))));}select.value=String(selected);el('monitors').hidden=count<2;status(data.capturePaused?'Screen paused — waiting for the client display to return':'Connected — '+(data.control?'mouse and keyboard':'view only'));if(!data.frame||data.capturePaused){hideFrame();return;}if(frame?.seq!==data.frame.seq){frame={seq:data.frame.seq,control:data.control};el('screen').src='data:image/jpeg;base64,'+data.frame.jpeg;el('screen').hidden=false;}}catch(e){if(v===revision)clear('Disconnected: '+e.message);}finally{busy=false;}}
el('request').addEventListener('submit',async e=>{e.preventDefault();if(!me||active)return;el('send').disabled=true;try{const id=el('id').value;const result=await call('request',{id,control:el('control').checked});active={id,requestId:result.requestId};revision++;el('stop').disabled=false;status('Waiting for local approval…');await tick();}catch(e){clear(e.message);}});
el('stop').addEventListener('click',async()=>{const owned=active;clear('Session ended locally');if(owned)try{await call('stop',owned);}catch{status('Disconnected; server lease will expire automatically.');}});
el('monitor').addEventListener('change',async()=>{const own=active;if(!own||switching)return;switching=true;revision++;hideFrame();const v=revision;el('monitor').disabled=true;try{await call('select',{...own,monitor:Number(el('monitor').value)});if(v===revision)status('Waiting for selected display…');}catch(e){if(v===revision)status('Display selection failed: '+e.message);}finally{el('monitor').disabled=false;if(v===revision){switching=false;await tick();}}});
async function send(event){const own=active,f=frame;if(!own||!f?.control||switching)return;try{await call('input',{...own,seq:f.seq,event});}catch(e){status('Input not accepted: '+e.message);}}
function pointer(e,button){e.preventDefault();const box=el('screen').getBoundingClientRect();if(!box.width||!box.height)return;el('screen').focus();send({kind:'click',button,x:Math.min(.999999,Math.max(0,(e.clientX-box.left)/box.width)),y:Math.min(.999999,Math.max(0,(e.clientY-box.top)/box.height))});}
el('screen').addEventListener('click',e=>pointer(e,'left'));el('screen').addEventListener('contextmenu',e=>pointer(e,'right'));
const keys=new Set(['Enter','Tab','Escape','Backspace','Delete','ArrowUp','ArrowDown','ArrowLeft','ArrowRight','Home','End','PageUp','PageDown']);
el('screen').addEventListener('keydown',e=>{if(!frame?.control||e.ctrlKey||e.altKey||e.metaKey||e.repeat)return;if(keys.has(e.key)){e.preventDefault();send({kind:'key',key:e.key});}else if(e.key.length===1){e.preventDefault();send({kind:'text',text:e.key});}});
fetch(apiPrefix+'/me',{cache:'no-store'}).then(r=>{checkSession(r);if(!r.ok)throw Error('Sign in required');return r.json();}).then(value=>{me=value;el('request').dataset.ready='yes';setInterval(tick,250);}).catch(e=>clear(e.message));
