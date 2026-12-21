import test from 'node:test';
import assert from 'node:assert/strict';
import {AttendedRegistry} from '../src/abit-attended-support.mjs';
const ctx={userId:'user/console/operator',sessionId:'a',email:'operator@example.test'};
const image=Buffer.from([255,216,255,224,10,20,255,217]).toString('base64');
function fixture(control=true){let t=100000;const audit=[];const reg=new AttendedRegistry({now:()=>t,audit:e=>audit.push(e)});const host=reg.register('local');const request=reg.request(ctx,host.id,control);return {reg,host,request,audit,advance:n=>t+=n};}
test('visible nine-digit ID, private token, exact operator and host binding',()=>{const {reg,host,request}=fixture();assert.match(host.id,/^\d{9}$/);assert.match(host.token,/^[A-Za-z0-9_-]{43}$/);assert.throws(()=>reg.pollHost(host.id,'wrong'),/HOST_UNAVAILABLE/);assert.throws(()=>reg.status({...ctx,sessionId:'b'},host.id,request.requestId),/REQUEST_UNAVAILABLE/);assert.equal(reg.pollHost(host.id,host.token).request.operator,ctx.email);});
test('no frame or input before explicit accept; reject clears request',()=>{const {reg,host,request}=fixture();assert.throws(()=>reg.frame(host.id,host.token,request.requestId,image),/NOT_ACCEPTED/);assert.throws(()=>reg.input(ctx,host.id,request.requestId,1,{kind:'key',key:'Enter'}),/CONTROL_NOT_ACCEPTED/);reg.decide(host.id,host.token,request.requestId,false);assert.equal(reg.status(ctx,host.id,request.requestId).state,'rejected');assert.throws(()=>reg.decide(host.id,host.token,request.requestId,true),/REQUEST_UNAVAILABLE/);});
test('accepted screen frame with click and keyboard delivered exactly once',()=>{const {reg,host,request,audit}=fixture();reg.decide(host.id,host.token,request.requestId,true);const frame=reg.frame(host.id,host.token,request.requestId,image);assert.equal(reg.status(ctx,host.id,request.requestId).frame.jpeg,image);for(const event of [{kind:'click',button:'left',x:.2,y:.4},{kind:'text',text:'ABiT QA'},{kind:'key',key:'Enter'}])reg.input(ctx,host.id,request.requestId,frame.seq,event);assert.equal(reg.pollHost(host.id,host.token).events.length,3);assert.equal(reg.pollHost(host.id,host.token).events.length,0);assert.equal(audit[1].event,'attended.accepted');});
test('view-only consent never grants input',()=>{const {reg,host,request}=fixture(false);reg.decide(host.id,host.token,request.requestId,true);const f=reg.frame(host.id,host.token,request.requestId,image);assert.throws(()=>reg.input(ctx,host.id,request.requestId,f.seq,{kind:'text',text:'test'}),/CONTROL_NOT_ACCEPTED/);});
test('stop, stale frame, expired lease, invalid events, no new requests while busy',()=>{const {reg,host,request,advance}=fixture();assert.throws(()=>reg.request(ctx,host.id,true),/HOST_BUSY/);reg.decide(host.id,host.token,request.requestId,true);const f=reg.frame(host.id,host.token,request.requestId,image);assert.throws(()=>reg.input(ctx,host.id,request.requestId,f.seq,{kind:'shell',command:'test'}),/INVALID_INPUT/);advance(4000);assert.throws(()=>reg.input(ctx,host.id,request.requestId,f.seq,{kind:'key',key:'Enter'}),/STALE_FRAME/);reg.stopHost(host.id,host.token,request.requestId);assert.equal(reg.status(ctx,host.id,request.requestId).frame,null);assert.throws(()=>reg.frame(host.id,host.token,request.requestId,image),/NOT_ACCEPTED/);const newer=reg.request(ctx,host.id,true);assert.throws(()=>reg.decide(host.id,host.token,request.requestId,true),/REQUEST_UNAVAILABLE/);advance(13000);assert.equal(reg.pollHost(host.id,host.token).request.state,'expired');assert.equal(reg.status(ctx,host.id,newer.requestId).frame,null);});

test('modal local consent may remain open beyond host heartbeat while operator remains present',()=>{const {reg,host,request,advance}=fixture();advance(10000);assert.equal(reg.status(ctx,host.id,request.requestId).state,'pending');advance(10000);assert.equal(reg.status(ctx,host.id,request.requestId).state,'pending');advance(10000);assert.equal(reg.status(ctx,host.id,request.requestId).state,'pending');assert.throws(()=>reg.input(ctx,host.id,request.requestId,1,{kind:'key',key:'Enter'}),/CONTROL_NOT_ACCEPTED/);assert.equal(reg.decide(host.id,host.token,request.requestId,true).state,'active');});

test('multi-monitor selection is consent-bound and invalidates stale frames and input',()=>{
 const {reg,host,request}=fixture(); const id=host.id,rid=request.requestId,t=host.token;
 assert.throws(()=>reg.select(ctx,id,rid,1),/NOT_ACCEPTED/);
 assert.throws(()=>reg.decide(id,t,rid,true,17),/INVALID_MONITORS/);
 assert.equal(reg.decide(id,t,rid,true,2).monitors,2);
 const f=reg.frame(id,t,rid,image,0,0);
 reg.input(ctx,id,rid,f.seq,{kind:'key',key:'Enter'});
 assert.throws(()=>reg.select({...ctx,sessionId:'other'},id,rid,1),/REQUEST_UNAVAILABLE/);
 assert.throws(()=>reg.select(ctx,id,rid,2),/INVALID_MONITOR/);
 const selected=reg.select(ctx,id,rid,1);
 assert.equal(selected.monitor,1);assert.equal(selected.displayRevision,1);
 assert.equal(reg.status(ctx,id,rid).frame,null);
 assert.deepEqual(reg.pollHost(id,t).events,[]);
 assert.throws(()=>reg.frame(id,t,rid,image,0,0),/DISPLAY_CHANGED/);
 assert.throws(()=>reg.input(ctx,id,rid,f.seq,{kind:'key',key:'Enter'}),/STALE_FRAME/);
 const g=reg.frame(id,t,rid,image,1,1);
 assert.throws(()=>reg.input(ctx,id,rid,f.seq,{kind:'key',key:'Enter'}),/STALE_FRAME/);
 reg.input(ctx,id,rid,g.seq,{kind:'click',x:0.5,y:0.5,button:'left'});
 assert.equal(reg.pollHost(id,t).events.length,1);
});
test('capture pause clears pixels and input; only fresh consent-bound frame restores control',()=>{
 const {reg,host,request}=fixture();const id=host.id,rid=request.requestId,t=host.token;
 assert.throws(()=>reg.pause(id,t,rid,0,0),/NOT_ACCEPTED/);
 reg.decide(id,t,rid,true,2);
 const f=reg.frame(id,t,rid,image);
 reg.input(ctx,id,rid,f.seq,{kind:'key',key:'Enter'});
 reg.pause(id,t,rid,0,0);
 assert.equal(reg.status(ctx,id,rid).capturePaused,true);
 assert.equal(reg.status(ctx,id,rid).frame,null);
 assert.deepEqual(reg.pollHost(id,t).events,[]);
 assert.throws(()=>reg.input(ctx,id,rid,f.seq,{kind:'key',key:'Enter'}),/STALE_FRAME/);
 const g=reg.frame(id,t,rid,image);
 assert.equal(reg.status(ctx,id,rid).capturePaused,false);
 assert.throws(()=>reg.input(ctx,id,rid,f.seq,{kind:'key',key:'Enter'}),/STALE_FRAME/);
 reg.input(ctx,id,rid,g.seq,{kind:'key',key:'Enter'});
 reg.stopHost(id,t,rid);
 assert.throws(()=>reg.frame(id,t,rid,image),/NOT_ACCEPTED/);
 assert.throws(()=>reg.select(ctx,id,rid,1),/NOT_ACCEPTED/);
});

test('pointer gestures require explicit control consent and advertised host support; move events coalesce',()=>{
 const {reg,host,request}=fixture();const id=host.id,t=host.token,rid=request.requestId;
 reg.decide(id,t,rid,true,1,true);const f=reg.frame(id,t,rid,image,0,0,{x:.5,y:.5});
 const move={kind:'move',x:.2,y:.3};reg.input(ctx,id,rid,f.seq,move);
 reg.input(ctx,id,rid,f.seq,{...move,x:.4});
 reg.input(ctx,id,rid,f.seq,{kind:'drag',x:.2,y:.3,toX:.7,toY:.8});
 reg.input(ctx,id,rid,f.seq,{kind:'wheel',x:.3,y:.4,steps:-2});
 assert.deepEqual(reg.pollHost(id,t).events,[{...move,x:.4},{kind:'drag',x:.2,y:.3,toX:.7,toY:.8},{kind:'wheel',x:.3,y:.4,steps:-2}]);
 assert.deepEqual(reg.status(ctx,id,rid).frame.cursor,{x:.5,y:.5});
 for(const e of [{kind:'move',x:1,y:0},{kind:'drag',x:0,y:0,toX:-1,toY:0},{kind:'wheel',x:0,y:0,steps:4}])assert.throws(()=>reg.input(ctx,id,rid,f.seq,e),/INVALID_INPUT/);
 const old=fixture();old.reg.decide(old.host.id,old.host.token,old.request.requestId,true);const prev=old.reg.frame(old.host.id,old.host.token,old.request.requestId,image);
 assert.throws(()=>old.reg.input(ctx,old.host.id,old.request.requestId,prev.seq,move),/POINTER_GESTURES_UNAVAILABLE/);
 const view=fixture(false);view.reg.decide(view.host.id,view.host.token,view.request.requestId,true,1,true);const v=view.reg.frame(view.host.id,view.host.token,view.request.requestId,image);
 assert.throws(()=>view.reg.input(ctx,view.host.id,view.request.requestId,v.seq,move),/CONTROL_NOT_ACCEPTED/);
});
test('gesture queue expires with stale pixels and is dropped on display change or stop',()=>{
 const {reg,host,request,advance}=fixture();const id=host.id,t=host.token,rid=request.requestId;
 reg.decide(id,t,rid,true,2,true);let f=reg.frame(id,t,rid,image);
 reg.input(ctx,id,rid,f.seq,{kind:'drag',x:.2,y:.2,toX:.8,toY:.8});advance(3100);
 assert.deepEqual(reg.pollHost(id,t).events,[]);
 f=reg.frame(id,t,rid,image);reg.input(ctx,id,rid,f.seq,{kind:'move',x:.5,y:.7});
 reg.select(ctx,id,rid,1);assert.deepEqual(reg.pollHost(id,t).events,[]);
 reg.stopHost(id,t,rid);assert.throws(()=>reg.input(ctx,id,rid,f.seq,{kind:'move',x:.5,y:.7}),/CONTROL_NOT_ACCEPTED/);
});
