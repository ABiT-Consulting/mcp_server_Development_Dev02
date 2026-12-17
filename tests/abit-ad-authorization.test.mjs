import test from 'node:test';
import assert from 'node:assert/strict';
import { createAdAuthorization, AD_AUTHORIZATION_TTL_SECONDS } from '../src/abit-ad-authorization.mjs';
const SID='S-1-5-21-111-222-333',user=rid=>'user/console/~ad:'+SID+'-'+rid;
const configuration={realm:'ABITCONS.COM',upnSuffix:'abitcons.com',dcHostname:'devserver16.abitcons.com',searchBase:'DC=abitcons,DC=com',domainSid:SID,netbiosDomain:'ABITCONSULTING',requiredGroupSids:[SID+'-513']};
test('only bounded fresh positive directory proof is cached, with deadline measured before the query',async()=>{
  let now=1000000,calls=0;
  const auth=createAdAuthorization({configuration,now:()=>now,check:async()=>{calls++;now+=2000;return {allowed:true};}});
  const first=await auth.require(user(1001));assert.equal(first.expiresAt,1000+AD_AUTHORIZATION_TTL_SECONDS);
  now=1299000;assert.deepEqual(await auth.require(user(1001)),first);assert.equal(calls,1);
  now=1300000;assert.equal((await auth.require(user(1001))).expiresAt,1600);assert.equal(calls,2);
  auth.close();await assert.rejects(auth.require(user(1001)),e=>e.code==='AD_DIRECTORY_UNAVAILABLE');
});
test('missing or malformed directory results deny without a confirmed-policy revocation',async()=>{
  for(const proof of [undefined,null,{},true,{allowed:1},{allowed:'true'}]){
    const ended=[],denied=[],auth=createAdAuthorization({configuration,check:()=>proof,onDenied:id=>denied.push(id),onUnavailable:id=>ended.push(id)});
    await assert.rejects(auth.require(user(1001)),e=>e.code==='AD_DIRECTORY_UNAVAILABLE');
    assert.deepEqual(denied,[]);assert.deepEqual(ended,[user(1001)]);auth.close();
  }
});
test('synchronous checker failures recover after bounded deny-only backoff instead of retaining a rejected promise',async()=>{
  let now=1000000,fail=true,calls=0;
  const auth=createAdAuthorization({configuration,now:()=>now,check:()=>{calls++;if(fail)throw new Error('private detail');return {allowed:true};}});
  await assert.rejects(auth.require(user(1001)),e=>e.code==='AD_DIRECTORY_UNAVAILABLE'&&!e.message.includes('private detail'));
  fail=false;await assert.rejects(auth.require(user(1001)),e=>e.code==='AD_DIRECTORY_UNAVAILABLE');assert.equal(calls,1);
  now+=5000;assert.equal((await auth.require(user(1001))).expiresAt,1305);assert.equal(calls,2);auth.close();
});
test('verified directory denial invokes revocation and never serves the former positive proof',async()=>{
  let now=1000000,allowed=true;const denied=[];
  const auth=createAdAuthorization({configuration,now:()=>now,check:async()=>({allowed}),onDenied:id=>denied.push(id)});
  await auth.require(user(1001));allowed=false;now+=300000;
  await assert.rejects(auth.require(user(1001)),e=>e.code==='AD_DIRECTORY_DENIED');assert.deepEqual(denied,[user(1001)]);auth.close();
});
test('foreign, local and malformed SID authorities never query the directory',async()=>{
  let calls=0;const auth=createAdAuthorization({configuration,check:async()=>{calls++;return {allowed:true};}});
  for(const id of ['user/console/local','user/console/~oidc:1001','user/console/~ad:S-1-5-21-444-555-666-1001',user('0001'),user('4294967296'),'user/other/~ad:'+SID+'-1001']){
    await assert.rejects(auth.require(id),e=>e.code==='AD_DIRECTORY_DENIED');
  }
  assert.equal(calls,0);auth.close();
});
test('in-flight directory checks coalesce and the bounded cache refuses saturation without starting additional queries',async()=>{
  let calls=0,release;const wait=new Promise(resolve=>{release=resolve;});
  const auth=createAdAuthorization({configuration,check:async()=>{calls++;await wait;return {allowed:true};}});
  const pending=Array.from({length:1024},(_,i)=>auth.require(user(i+10000)));
  const repeated=auth.require(user(10000));
  await new Promise(resolve=>setImmediate(resolve));assert.equal(calls,1024);
  await assert.rejects(auth.require(user(99999)),e=>e.code==='AD_DIRECTORY_UNAVAILABLE');assert.equal(calls,1024);
  release();await Promise.all([...pending,repeated]);assert.equal(calls,1024);
  await auth.require(user(99999));assert.equal(calls,1025);auth.close();
});
