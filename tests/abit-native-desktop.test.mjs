import test from 'node:test';
import assert from 'node:assert/strict';
import { NativeDesktopBridge, desktopPermission, nativeKeySequence } from '../src/abit-native-desktop.mjs';

const deviceId='node/console/device-a';
const groupId='mesh/console/group-a';
const ctx={userId:'user/console/operator',meshCookie:'xid=PRIVATE_COOKIE; xid.sig=PRIVATE_SIGNATURE'};
function evidence(rights=8,extra={}) {
  return {identity:{_id:ctx.userId,links:{}},groups:[{_id:groupId,links:{[ctx.userId]:{rights}}}],node:{_id:deviceId,meshid:groupId,links:{}},...extra};
}
function harness(t, options={}) {
  const state={authorized:0,visible:true,online:true,capable:true,permission:{view:true,input:true},pixels:Buffer.from('remote-device-pixels'),sent:[],closed:0,now:1000};
  const driverFactory=async()=>({
    permissions:async()=>({...state.permission}),
    capture:async()=>{
      if(state.captureError)throw state.captureError;
      return {width:800,height:600,mimeType:'image/jpeg',data:Buffer.from(state.pixels)};
    },
    send:async input=>{state.sent.push({...input});if(state.sendError)throw state.sendError;},
    close:async()=>{state.closed++;}
  });
  const service={permittedDevice:async(context,id,operation)=>{
    state.authorized++;
    assert.equal(context.userId,ctx.userId);
    assert.equal(id,deviceId);
    if(!state.visible)throw Object.assign(new Error('sensitive PRIVATE_COOKIE'),{code:'DEVICE_DENIED'});
    return operation({identity:{_id:ctx.userId}},{_id:deviceId,conn:state.online?1:0,agent:{caps:state.capable?1:0}});
  }};
  const bridge=new NativeDesktopBridge({service,meshBaseUrl:'https://mesh.example/console/',driverFactory,clock:()=>state.now,...options});
  t.after(()=>bridge.close());
  return {bridge,state,open:(viewOnly=false)=>bridge.action(ctx,{device_id:deviceId,action:'open',view_only:viewOnly})};
}
const call=(bridge,session,input)=>bridge.action(ctx,{device_id:deviceId,session_id:session.sessionId,frame_id:session.frameId,...input});
const hasCode=code=>error=>{assert.equal(error.code,code);assert(!error.message.includes('PRIVATE_COOKIE'));return true;};

test('desktop rights preserve direct, group, device, view-only, limited and no-desktop restrictions',()=>{
  assert.deepEqual(desktopPermission(evidence()),{view:true,input:true,rights:8});
  for(const restriction of [256,4096])assert.equal(desktopPermission(evidence(8|restriction)).input,false);
  assert.equal(desktopPermission(evidence(8|65536)).view,false);
  const viaGroup=evidence(0);
  viaGroup.identity.links['ugrp/console/team']={rights:1};
  viaGroup.groups[0].links['ugrp/console/team']={rights:8};
  assert.equal(desktopPermission(viaGroup).input,true);
  viaGroup.groups[0].links={};
  viaGroup.node.links['ugrp/console/team']={rights:8};
  assert.equal(desktopPermission(viaGroup).input,true);
  const direct=evidence(0);direct.identity.links[deviceId]={rights:8};
  assert.equal(desktopPermission(direct).input,true);
  const admin=evidence(0);admin.identity.siteadmin=0xffffffff;
  assert.equal(desktopPermission(admin).view,false,'site admin alone must not become a superadmin facade');
  admin.manageAllDeviceGroups=true;
  assert.equal(desktopPermission(admin).input,true);
  admin.identity.removeRights=65536;
  assert.equal(desktopPermission(admin).view,false);
  admin.identity.removeRights=256;
  assert.equal(desktopPermission(admin).view,true);
  assert.equal(desktopPermission(admin).input,false);
});

test('native key mapping is bounded and always releases held modifiers',()=>{
  assert.deepEqual(nativeKeySequence('Control+Shift+A'),[[1,17,false],[1,16,false],[1,65,false],[2,65,false],[2,16,false],[2,17,false]]);
  assert.deepEqual(nativeKeySequence('Delete'),[[1,46,true],[2,46,true]]);
  for(const bad of ['','Control+Control+A','F99','A+B','a'.repeat(65)])assert.throws(()=>nativeKeySequence(bad),hasCode('INVALID_KEY'));
});

test('only verified TLS or loopback HTTP console configuration is accepted',()=>{
  const service={permittedDevice:async()=>{}};
  for(const base of ['http://remote.example/console/','https://secret:password@mesh.example/console/','https://mesh.example/','https://mesh.example/console/?auth=private']) {
    assert.throws(()=>new NativeDesktopBridge({service,meshBaseUrl:base}),hasCode('INVALID_CONFIG'));
  }
  assert.doesNotThrow(()=>new NativeDesktopBridge({service,meshBaseUrl:'http://127.0.0.1:1234/console/'}));
});

test('frames identify only the selected device/session and expose no upstream authentication',async t=>{
  const {bridge,state,open}=harness(t);
  const result=await open();
  assert.equal(result.deviceId,deviceId);
  assert.equal(result.width,800);assert.equal(result.height,600);
  assert.match(result.sessionId,/^[0-9a-f-]{36}$/);
  assert.match(result.frameId,/^[0-9a-f-]{36}$/);
  assert.equal(result.screenshot.mimeType,'image/jpeg');
  assert.equal(Buffer.from(result.screenshot.data,'base64').toString(),'remote-device-pixels');
  assert(!JSON.stringify(result).includes('PRIVATE_'));
  assert(!JSON.stringify(result).includes('mesh.example'));
  assert.equal(state.authorized,1);
  await assert.rejects(bridge.action({...ctx,userId:'user/console/other'},{device_id:deviceId,session_id:result.sessionId,action:'snapshot'}),hasCode('DESKTOP_SESSION_DENIED'));
  await assert.rejects(bridge.action(ctx,{device_id:'node/console/other',session_id:result.sessionId,action:'snapshot'}),hasCode('DESKTOP_SESSION_DENIED'));
  await assert.rejects(bridge.action(ctx,{action:'snapshot'}),hasCode('INVALID_DEVICE'));
});

test('open defaults to view only and fresh upstream permission gates every image and input',async t=>{
  const {bridge,state}=harness(t);
  const result=await bridge.action(ctx,{device_id:deviceId,action:'open'});
  assert.equal(result.viewOnly,true);
  await assert.rejects(call(bridge,result,{action:'click',x:30,y:30}),hasCode('DESKTOP_INPUT_DENIED'));
  assert.equal(state.sent.length,0);
  state.permission={view:false,input:false};
  await assert.rejects(call(bridge,result,{action:'snapshot'}),hasCode('DESKTOP_DENIED'));
  assert.equal(state.closed,1);
  await assert.rejects(call(bridge,result,{action:'snapshot'}),hasCode('DESKTOP_SESSION_DENIED'));
});

test('live device revocation closes session and never sends input',async t=>{
  const {bridge,state,open}=harness(t);
  const result=await open();
  state.visible=false;
  await assert.rejects(call(bridge,result,{action:'type',text:'hello'}),hasCode('DEVICE_DENIED'));
  assert.equal(state.sent.length,0);assert.equal(state.closed,1);assert.equal(state.authorized,2);
});

test('stale, expired, changed or out-of-bounds frames cannot generate native input',async t=>{
  const {bridge,state,open}=harness(t);
  let result=await open();
  await assert.rejects(call(bridge,result,{action:'click',frame_id:'00000000-0000-0000-0000-000000000000',x:1,y:1}),hasCode('DESKTOP_FRAME_STALE'));
  await assert.rejects(call(bridge,result,{action:'click',x:800,y:1}),hasCode('INVALID_COORDINATE'));
  state.now+=30001;
  await assert.rejects(call(bridge,result,{action:'click',x:1,y:1}),hasCode('DESKTOP_FRAME_STALE'));
  result=await call(bridge,result,{action:'snapshot'});
  state.pixels=Buffer.from('changed-device-pixels');
  await assert.rejects(call(bridge,result,{action:'click',x:1,y:1}),hasCode('DESKTOP_FRAME_STALE'));
  assert.equal(state.sent.length,0);
});

test('a grounded native input is sent once, yields a new frame, and does not claim verified effect',async t=>{
  const {bridge,state,open}=harness(t);
  const first=await open();
  const second=await call(bridge,first,{action:'click',x:30,y:40,button:'left'});
  assert.equal(state.sent.length,1);
  assert.equal(second.inputStatus,'sent');assert.equal(second.effectVerified,false);
  assert.notEqual(second.frameId,first.frameId);
  await assert.rejects(call(bridge,first,{action:'click',x:30,y:40}),hasCode('DESKTOP_FRAME_STALE'));
  assert.equal(state.sent.length,1);
  const third=await call(bridge,second,{action:'type',text:'PRIVATE_TYPED_VALUE'});
  assert.equal(state.sent.length,2);
  assert(!JSON.stringify(third).includes('PRIVATE_TYPED_VALUE'));
});

test('uncertain input closes session, redacts raw errors and never automatically retries',async t=>{
  const {bridge,state,open}=harness(t);
  const first=await open();
  state.sendError=new Error('ws://private/?auth=PRIVATE_COOKIE');
  await assert.rejects(call(bridge,first,{action:'key',key:'Enter'}),hasCode('OUTCOME_UNKNOWN'));
  assert.equal(state.sent.length,1);assert.equal(state.closed,1);
  await assert.rejects(call(bridge,first,{action:'key',key:'Enter'}),hasCode('DESKTOP_SESSION_DENIED'));
  assert.equal(state.sent.length,1);
});

test('image failure after dispatch is an unknown outcome, never a completed input',async t=>{
  const {bridge,state,open}=harness(t,{driverFactory:async()=>({
    permissions:async()=>({view:true,input:true}),
    capture:async()=>{
      if(state.sent.length)throw new Error('private raw transport diagnostic');
      return {width:800,height:600,data:Buffer.from('image')};
    },
    send:async input=>state.sent.push(input),
    close:async()=>state.closed++
  })});
  const first=await open();
  await assert.rejects(call(bridge,first,{action:'scroll',x:10,y:10,delta:120}),hasCode('OUTCOME_UNKNOWN'));
  assert.equal(state.sent.length,1);assert.equal(state.closed,1);
});

test('offline/non-KVM agents and unverified open failures are explicit and sanitized',async t=>{
  const {bridge,state,open}=harness(t);
  state.online=false;await assert.rejects(open(),hasCode('DEVICE_OFFLINE'));
  state.online=true;state.capable=false;await assert.rejects(open(),hasCode('DESKTOP_UNAVAILABLE'));
  const second=harness(t,{driverFactory:async()=>{throw Object.assign(new Error('PRIVATE_COOKIE https://private/?auth=SECRET'),{code:'NETWORK_ERROR'});}});
  await assert.rejects(second.open(),hasCode('DESKTOP_CONSOLE_UNAVAILABLE'));
  assert.equal(state.sent.length,0);
});

test('idle and explicit close release private browser/relay resources',async t=>{
  const {bridge,state,open}=harness(t,{idleMs:30,maxSessions:1});
  const first=await open();
  await assert.rejects(open(),hasCode('DESKTOP_SESSION_LIMIT'));
  await new Promise(resolve=>setTimeout(resolve,60));
  assert.equal(state.closed,1);
  await assert.rejects(call(bridge,first,{action:'snapshot'}),hasCode('DESKTOP_SESSION_DENIED'));
  const second=await open();
  assert.equal((await call(bridge,second,{action:'close'})).closed,true);
  assert.equal(state.closed,2);
});

test('native MCP registration emits images separately and excludes the private driver',async t=>{
  const {bridge}=harness(t);
  let registration;
  bridge.register({ctx,device:{},register:(...args)=>{registration=args;}});
  assert.equal(registration[0],'native_desktop_action');
  const result=await registration[4]({device_id:deviceId,action:'open'});
  assert.deepEqual(result.__mcpContent.map(value=>value.type),['text','image']);
  assert.equal(result.__mcpContent[1].mimeType,'image/jpeg');
  assert(!result.__mcpContent[0].text.includes('PRIVATE_'));
});
