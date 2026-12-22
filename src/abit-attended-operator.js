'use strict';
const el=id=>document.getElementById(id);
let me,active=null,frame=null,busy=false,revision=0,switching=false,gesture=null,moveBusy=false,lastMove=0;
const status=s=>el('status').textContent=s;
async function call(action,body){const res=await fetch('/api/attended/'+action,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':me.csrf,'X-ABiT-Session':me.sessionId},body:JSON.stringify(body),cache:'no-store'});const data=await res.json();if(!res.ok)throw Error(data.error?.code||'REQUEST_FAILED');return data;}
function hideFrame(){gesture=null;el("remoteCursor").hidden=true;frame=null;el('screen').hidden=true;el('screen').removeAttribute('src');}
function clear(message){el("captureNotice").hidden=true;revision++;active=null;switching=false;el('monitors').hidden=true;hideFrame();el('screen').hidden=true;el('screen').removeAttribute('src');el('stop').disabled=true;el('send').disabled=false;status(message);}
async function tick(){if(!active||busy||switching)return;busy=true;const own=active,v=revision;try{const data=await call('status',own);if(v!==revision)return;if(!['pending','active'].includes(data.state)){clear('Session '+data.state);return;}if(switching)return;if(data.state==='pending'){status('Waiting for local approval…');return;}const count=data.monitors||1,selected=data.monitor||0;const select=el('monitor');if(select.options.length!==count){select.replaceChildren(...Array.from({length:count},(_,i)=>new Option('Screen '+(i+1),String(i))));}select.value=String(selected);el('monitors').hidden=count<2;status(data.capturePaused?'Screen paused — waiting for the client display to return':'Connected — '+(data.control?'mouse and keyboard':'view only'));el('captureNotice').hidden=!data.capturePaused;if(!data.frame||data.capturePaused){hideFrame();return;}if(frame?.seq!==data.frame.seq){frame={seq:data.frame.seq,control:data.control,gestures:data.pointerGestures===true};const c=data.frame.cursor;const marker=el("remoteCursor");marker.hidden=!c;if(c){marker.style.left=(c.x*100)+"%";marker.style.top=(c.y*100)+"%";}el('screen').src='data:image/jpeg;base64,'+data.frame.jpeg;el('screen').hidden=false;}}catch(e){if(v===revision)clear('Disconnected: '+e.message);}finally{busy=false;}}
el('request').addEventListener('submit',async e=>{e.preventDefault();if(!me||active)return;el('send').disabled=true;try{const id=el('id').value;const result=await call('request',{id,control:el('control').checked});active={id,requestId:result.requestId};revision++;el('stop').disabled=false;status('Waiting for local approval…');await tick();}catch(e){clear(e.message);}});
el('stop').addEventListener('click',async()=>{const owned=active;clear('Session ended locally');if(owned)try{await call('stop',owned);}catch{status('Disconnected; server lease will expire automatically.');}});
el('monitor').addEventListener('change',async()=>{const own=active;if(!own||switching)return;switching=true;revision++;el("captureNotice").hidden=true;hideFrame();const v=revision;el('monitor').disabled=true;try{await call('select',{...own,monitor:Number(el('monitor').value)});if(v===revision)status('Waiting for selected display…');}catch(e){if(v===revision)status('Display selection failed: '+e.message);}finally{el('monitor').disabled=false;if(v===revision){switching=false;await tick();}}});
async function send(event){const own=active,f=frame;if(!own||!f?.control||switching)return;try{await call('input',{...own,seq:f.seq,event});}catch(e){status('Input not accepted: '+e.message);}}
function point(e){
 const box=el('screen').getBoundingClientRect();if(!box.width||!box.height)return null;
 return {x:Math.min(.999999,Math.max(0,(e.clientX-box.left)/box.width)),y:Math.min(.999999,Math.max(0,(e.clientY-box.top)/box.height))};
}
const image=el('screen');
image.addEventListener('pointerdown',e=>{
 if(e.pointerType!=='mouse'||!active||!frame?.control||switching||![0,2].includes(e.button))return;
 const p=point(e);if(!p)return;e.preventDefault();image.focus();image.setPointerCapture(e.pointerId);
 gesture={id:e.pointerId,button:e.button,p,revision,px:e.clientX,py:e.clientY,gestures:frame.gestures};
});
image.addEventListener('pointermove',async e=>{
 if(gesture||!active||!frame?.control||!frame.gestures||switching||moveBusy||e.pointerType!=='mouse'||e.buttons!==0||performance.now()-lastMove<120)return;
 const p=point(e);if(!p)return;lastMove=performance.now();moveBusy=true;
 try{await send({kind:'move',...p});}finally{moveBusy=false;}
});
image.addEventListener('pointerup',e=>{
 const g=gesture;gesture=null;if(!g||g.id!==e.pointerId||g.revision!==revision||!frame?.control||switching)return;
 e.preventDefault();const p=point(e);if(!p)return;
 if(g.button===0&&g.gestures&&Math.hypot(e.clientX-g.px,e.clientY-g.py)>=5)send({kind:'drag',...g.p,toX:p.x,toY:p.y});
 else send({kind:'click',button:g.button===0?'left':'right',...p});
});
image.addEventListener('pointercancel',()=>{gesture=null;});
image.addEventListener('lostpointercapture',()=>{gesture=null;});
image.addEventListener('contextmenu',e=>e.preventDefault());
image.addEventListener('wheel',e=>{
 if(!frame?.control||!frame.gestures||switching||gesture||e.deltaY===0)return;
 const p=point(e);if(!p)return;e.preventDefault();
 const steps=-Math.sign(e.deltaY)*Math.min(3,Math.max(1,Math.round(Math.abs(e.deltaY)/(e.deltaMode===0?100:3))));
 send({kind:'wheel',...p,steps});
},{passive:false});
const keys=new Set(['Enter','Tab','Escape','Backspace','Delete','ArrowUp','ArrowDown','ArrowLeft','ArrowRight','Home','End','PageUp','PageDown']);
el('screen').addEventListener('keydown',e=>{if(!frame?.control||e.ctrlKey||e.altKey||e.metaKey||e.repeat)return;if(keys.has(e.key)){e.preventDefault();send({kind:'key',key:e.key});}else if(e.key.length===1){e.preventDefault();send({kind:'text',text:e.key});}});
fetch('/api/me',{cache:'no-store'}).then(r=>{if(!r.ok)throw Error('Sign in required');return r.json();}).then(value=>{me=value;setInterval(tick,250);}).catch(e=>clear(e.message));
