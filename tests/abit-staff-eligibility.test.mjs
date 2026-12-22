import test from 'node:test';
import assert from 'node:assert/strict';
import {createStaffEligibility} from '../src/abit-staff-eligibility.mjs';
const account='staff@example.test', clientId='test-client';
const valid={issuer:'https://erp.abit.ai',clientId,active:true,user:account};
const user={name:account,enabled:1,user_type:'System User'};
const build=readUser=>createStaffEligibility({clientId,approvedUsers:[account],readUser});
test('approved canonical active ERP staff have attended-only entitlement',async()=>assert.deepEqual(await build(async()=>user).authorize(valid),{user:account,scope:'attended-only'}));
test('wrong issuer, audience, inactive token and unapproved canonical user denied before directory lookup',async()=>{
 for(const patch of [{issuer:'https://other.example.test'},{clientId:'other'},{active:false},{user:'other@example.test'},{user:'STAFF@example.test'}])await assert.rejects(build(async()=>assert.fail('unexpected lookup')).authorize({...valid,...patch}),{code:'STAFF_DENIED'});
});
test('disabled, guest, missing or mismatched canonical directory record denied',async()=>{
 for(const record of [null,{...user,enabled:0},{...user,user_type:'Website User'},{...user,name:'other@example.test'}])await assert.rejects(build(async()=>record).authorize(valid),{code:'STAFF_DENIED'});
});
test('directory outage fails closed and no stale positive entitlement persists',async()=>{
 let record=user;const gate=build(async()=>record);await gate.authorize(valid);record={...user,enabled:0};await assert.rejects(gate.authorize(valid),{code:'STAFF_DENIED'});
 await assert.rejects(build(async()=>{throw Error('outage');}).authorize(valid),{code:'STAFF_UNAVAILABLE'});
});
test('missing or duplicate allowlist configuration rejected',()=>{
 for(const approvedUsers of [[],[account,account],['*']])assert.throws(()=>createStaffEligibility({clientId,approvedUsers,readUser:async()=>user}));
});
