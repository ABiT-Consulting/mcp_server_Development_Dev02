import test from 'node:test';
import assert from 'node:assert/strict';
import { createMeshInvitationBackend, INVITED_GROUP_RIGHTS } from '../src/abit-mesh-invitation.mjs';

const administratorId='user/console/bootstrap-fixture';
const groupId='mesh/console/pilot-fixture';
const invitedUserId='user/console/owner.fixture';
const administratorCookie='xid=FIXTURE_ADMIN_COOKIE';
const password='Fixture-Only-Password-123!';
const baseUrl='https://mesh.example.invalid/console/';
const target=()=>({
  meshCookie:administratorCookie,userId:administratorId,username:'owner.fixture',
  groupId,rights:INVITED_GROUP_RIGHTS,password,
  displayName:'Owner fixture',email:'owner@example.invalid'
});
const fault=code=>Object.assign(new Error('Fixture operation failed'),{code});
const hasCode=code=>error=>{assert.equal(error.code,code);return true;};
const operations=state=>state.calls.map(call=>call.method);
const count=(state,method)=>state.calls.filter(call=>call.method===method).length;

function harness() {
  const state={
    identity:{_id:administratorId,siteadmin:0xffffffff},
    groups:[{_id:groupId,mtype:2}],users:[],calls:[],cookies:[],failures:{},
    pending:{identity:{_id:invitedUserId,siteadmin:0,links:{}},enrollmentRequired:true},
    afterGrant:null,uncertainCreate:null,uncertainGrant:null
  };
  const record=(method,args)=>{
    state.calls.push({method,args:args===undefined?undefined:structuredClone(args)});
    if(state.failures[method])throw state.failures[method];
  };
  const meshFactory=cookie=>{
    state.cookies.push(cookie);
    return {
      async connect(){record('connect');return structuredClone(state.identity);},
      async listDevices(){record('listDevices');return [];},
      async listGroups(){record('listGroups');return structuredClone(state.groups);},
      async listAccounts(){record('listAccounts');return structuredClone(state.users);},
      async createAccount(args){
        record('createAccount',args);
        state.users.push({_id:invitedUserId,siteadmin:0,links:{}});
        if(state.uncertainCreate)throw state.uncertainCreate;
      },
      async addAccountToGroup(args){
        record('addAccountToGroup',args);
        const account=state.users.find(user=>user._id===args.userId);
        if(!account)throw fault('NO_TEST_ACCOUNT');
        account.links={[args.groupId]:{rights:args.rights}};
        state.afterGrant?.(account);
        if(state.uncertainGrant)throw state.uncertainGrant;
      },
      close(){record('close');}
    };
  };
  const login=async input=>{record('login',input);return structuredClone(state.pending);};
  const backend=createMeshInvitationBackend({baseUrl,tlsCa:'FIXTURE_CA',meshFactory,login});
  return {state,backend};
}

test('authorization requires a verified full administrator and an ordinary device read, without mutations',async()=>{
  const {state,backend}=harness();
  assert.equal(INVITED_GROUP_RIGHTS,131087);
  assert.deepEqual(await backend.authorize(target()),{userId:invitedUserId,rights:131087});
  assert.deepEqual(operations(state),['connect','listDevices','listGroups','listAccounts','close']);
  assert.deepEqual(state.cookies,[administratorCookie]);
  assert.equal(count(state,'createAccount'),0);
  assert.equal(count(state,'addAccountToGroup'),0);
  assert.equal(count(state,'login'),0);
});

test('userinfo without complete MFA or a successful ordinary read cannot approve or provision',async t=>{
  for(const method of ['authorize','provision']){
    for(const code of ['MFA_SETUP_REQUIRED','AUTH_FAILED','CONNECTION_TIMEOUT']){
      await t.test(method+' '+code,async()=>{
        const {state,backend}=harness();state.failures.listDevices=fault(code);
        await assert.rejects(backend[method](target()),hasCode(code));
        assert.deepEqual(operations(state),['connect','listDevices','close']);
      });
    }
  }
});

test('a different account, limited administrator or string-valued role cannot approve setup',async t=>{
  const cases=[
    {name:'different identity',identity:{_id:'user/console/other',siteadmin:0xffffffff}},
    ...[0,1,8,0x7fffffff,-1,'4294967295'].map(siteadmin=>({name:'role '+String(siteadmin),identity:{_id:administratorId,siteadmin}}))
  ];
  for(const item of cases)await t.test(item.name,async()=>{
    const {state,backend}=harness();state.identity=item.identity;
    await assert.rejects(backend.provision(target()),hasCode('SETUP_ADMIN_REQUIRED'));
    assert.deepEqual(operations(state),['connect','close']);
  });
});

test('invalid usernames, group identifiers and privilege overrides are rejected before authentication',async t=>{
  const cases=[
    ...['','Uppercase','owner name','../owner','@owner','a'.repeat(65)].map(username=>({name:'username '+JSON.stringify(username),change:{username},code:'INVITATION_TARGET_INVALID'})),
    ...['','node/console/pilot','mesh/console/pilot/extra','mesh/console/'+'a'.repeat(513)].map(groupId=>({name:'group '+groupId.slice(0,35),change:{groupId},code:'INVITATION_TARGET_INVALID'})),
    ...[0,8,0xffffffff,-1,'131087'].map(rights=>({name:'rights '+rights,change:{rights},code:'INVITATION_RIGHTS_INVALID'}))
  ];
  for(const item of cases)await t.test(item.name,async()=>{
    const {state,backend}=harness();
    await assert.rejects(backend.authorize({...target(),...item.change}),hasCode(item.code));
    assert.deepEqual(operations(state),['close']);
  });
});

test('omitted rights still resolve to the single approved role',async()=>{
  const {state,backend}=harness();
  const input=target();delete input.rights;
  assert.deepEqual(await backend.authorize(input),{userId:invitedUserId,rights:131087});
  assert.equal(count(state,'createAccount'),0);
  assert.equal(count(state,'close'),1);
});

test('approval requires an existing same-domain native-agent group',async t=>{
  for(const item of [
    {name:'other domain',group:'mesh/other/pilot',groups:[{_id:'mesh/other/pilot',mtype:2}],code:'INVITATION_TARGET_INVALID'},
    {name:'missing group',group:groupId,groups:[],code:'INVITATION_GROUP_UNAVAILABLE'},
    {name:'non-agent group',group:groupId,groups:[{_id:groupId,mtype:1}],code:'INVITATION_GROUP_UNAVAILABLE'},
    {name:'similarly named group',group:groupId,groups:[{_id:groupId+'-other',mtype:2}],code:'INVITATION_GROUP_UNAVAILABLE'}
  ])await t.test(item.name,async()=>{
    const {state,backend}=harness();state.groups=item.groups;
    await assert.rejects(backend.provision({...target(),groupId:item.group}),hasCode(item.code));
    assert.equal(count(state,'listDevices'),1);
    assert.equal(count(state,'listAccounts'),0);
    assert.equal(count(state,'createAccount'),0);
    assert.equal(count(state,'close'),1);
  });
});

test('an existing invited account is refused without resetting credentials or adding permissions',async t=>{
  for(const method of ['authorize','provision'])await t.test(method,async()=>{
    const {state,backend}=harness();
    state.users=[{_id:invitedUserId,siteadmin:0,links:{'mesh/console/existing':{rights:8}}}];
    const before=structuredClone(state.users);
    await assert.rejects(backend[method](target()),hasCode('INVITED_ACCOUNT_EXISTS'));
    assert.deepEqual(state.users,before);
    assert.equal(count(state,'createAccount'),0);
    assert.equal(count(state,'login'),0);
    assert.equal(count(state,'addAccountToGroup'),0);
    assert.equal(count(state,'close'),1);
  });
});

test('provision rechecks authority and account availability after approval',async t=>{
  for(const scenario of ['admin revoked','account appeared','group removed'])await t.test(scenario,async()=>{
    const {state,backend}=harness();
    await backend.authorize(target());
    let code;
    if(scenario==='admin revoked'){state.identity.siteadmin=0;code='SETUP_ADMIN_REQUIRED';}
    if(scenario==='account appeared'){state.users.push({_id:invitedUserId,links:{}});code='INVITED_ACCOUNT_EXISTS';}
    if(scenario==='group removed'){state.groups=[];code='INVITATION_GROUP_UNAVAILABLE';}
    await assert.rejects(backend.provision(target()),hasCode(code));
    assert.equal(count(state,'connect'),2);
    assert.equal(count(state,'close'),2);
    assert.equal(count(state,'createAccount'),0);
  });
});

test('invalid password input cannot create an account',async t=>{
  for(const value of [undefined,null,123,'','x'.repeat(9),'x'.repeat(10),'Aa1!'+'x'.repeat(7),'x'.repeat(129),'x'.repeat(257)])await t.test(String(value).slice(0,25),async()=>{
    const {state,backend}=harness();
    await assert.rejects(backend.provision({...target(),password:value}),hasCode('INVITATION_PASSWORD_INVALID'));
    assert.equal(count(state,'createAccount'),0);
    assert.equal(count(state,'login'),0);
    assert.equal(count(state,'close'),1);
  });
});

test('password lengths at the live policy boundaries12 and128 are accepted',async t=>{
  for(const length of [12,128])await t.test('length '+length,async()=>{
    const {state,backend}=harness();const boundedPassword='Aa1!'+'x'.repeat(length-4);
    assert.deepEqual(await backend.provision({...target(),password:boundedPassword}),{userId:invitedUserId});
    assert.equal(state.calls.find(call=>call.method==='createAccount').args.password.length,length);
    assert.equal(count(state,'createAccount'),1);assert.equal(count(state,'addAccountToGroup'),1);
    assert.equal(count(state,'close'),1);
  });
});

test('provision creates an unprivileged account, verifies pending MFA, and grants only the exact approved group',async()=>{
  const {state,backend}=harness();
  const input={...target(),siteadmin:0xffffffff,emailVerified:true,links:{'mesh/console/other':{rights:0xffffffff}}};
  const result=await backend.provision(input);
  assert.deepEqual(result,{userId:invitedUserId});
  assert.deepEqual(operations(state),['connect','listDevices','listGroups','listAccounts','createAccount','login','addAccountToGroup','listAccounts','close']);
  assert.deepEqual(state.calls.find(call=>call.method==='createAccount').args,{
    username:input.username,password,displayName:input.displayName,email:input.email
  });
  assert.deepEqual(state.calls.find(call=>call.method==='login').args,{baseUrl,username:input.username,password,tlsCa:'FIXTURE_CA'});
  assert.deepEqual(state.calls.find(call=>call.method==='addAccountToGroup').args,{
    username:input.username,userId:invitedUserId,groupId,rights:131087
  });
  assert.deepEqual(state.users,[{_id:invitedUserId,siteadmin:0,links:{[groupId]:{rights:131087}}}]);
  const output=JSON.stringify(result);
  assert(!output.includes(password));assert(!output.includes(administratorCookie));
});

test('MFA-pending identity and zero privileges are mandatory before any group grant',async t=>{
  const cases=[
    {name:'wrong account',pending:{identity:{_id:'user/console/other',links:{}},enrollmentRequired:true},code:'INVITATION_MFA_REQUIRED'},
    {name:'other domain',pending:{identity:{_id:'user/other/owner.fixture',links:{}},enrollmentRequired:true},code:'INVITATION_MFA_REQUIRED'},
    {name:'MFA not pending',pending:{identity:{_id:invitedUserId,links:{}},enrollmentRequired:false},code:'INVITATION_MFA_REQUIRED'},
    {name:'missing pending flag',pending:{identity:{_id:invitedUserId,links:{}}},code:'INVITATION_MFA_REQUIRED'},
    {name:'new administrator',pending:{identity:{_id:invitedUserId,siteadmin:1,links:{}},enrollmentRequired:true},code:'INVITATION_MFA_REQUIRED'},
    {name:'already has TOTP',pending:{identity:{_id:invitedUserId,otpsecret:1,links:{}},enrollmentRequired:true},code:'INVITATION_MFA_REQUIRED'},
    {name:'pre-verified email',pending:{identity:{_id:invitedUserId,emailVerified:true,links:{}},enrollmentRequired:true},code:'INVITATION_MFA_REQUIRED'},
    {name:'unexpected group',pending:{identity:{_id:invitedUserId,links:{'mesh/console/other':{rights:8}}},enrollmentRequired:true},code:'INVITATION_SCOPE_MISMATCH'}
  ];
  for(const item of cases)await t.test(item.name,async()=>{
    const {state,backend}=harness();state.pending=item.pending;
    await assert.rejects(backend.provision(target()),hasCode(item.code));
    assert.equal(count(state,'createAccount'),1);
    assert.equal(count(state,'login'),1);
    assert.equal(count(state,'addAccountToGroup'),0);
    assert.equal(count(state,'close'),1);
  });
});

test('final account readback must contain exactly the intended group and role without elevated account flags',async t=>{
  const cases=[
    {name:'no links',change:account=>{account.links={};}},
    {name:'wrong rights',change:account=>{account.links[groupId].rights=0xffffffff;}},
    {name:'string rights',change:account=>{account.links[groupId].rights='131087';}},
    {name:'another group',change:account=>{account.links={'mesh/console/other':{rights:131087}};}},
    {name:'extra group',change:account=>{account.links['mesh/console/other']={rights:8};}},
    {name:'site administrator',change:account=>{account.siteadmin=0xffffffff;}},
    {name:'verified email',change:account=>{account.emailVerified=true;}},
    {name:'missing account',change:account=>{account._id='user/console/other';}}
  ];
  for(const item of cases)await t.test(item.name,async()=>{
    const {state,backend}=harness();state.afterGrant=item.change;
    await assert.rejects(backend.provision(target()),hasCode('INVITATION_SCOPE_MISMATCH'));
    assert.equal(count(state,'createAccount'),1);
    assert.equal(count(state,'addAccountToGroup'),1);
    assert.equal(count(state,'listAccounts'),2);
    assert.equal(count(state,'close'),1);
  });
});

test('uncertain account creation is never retried or followed by a grant',async()=>{
  const {state,backend}=harness();const error=fault('OUTCOME_UNKNOWN');state.uncertainCreate=error;
  await assert.rejects(backend.provision(target()),value=>value===error);
  assert.equal(state.users.length,1,'The test simulates a server-side creation before the response is lost.');
  assert.equal(count(state,'createAccount'),1);
  assert.equal(count(state,'login'),0);
  assert.equal(count(state,'addAccountToGroup'),0);
  assert.equal(count(state,'close'),1);
});

test('uncertain group mutation is never retried or presented as confirmed success',async()=>{
  const {state,backend}=harness();const error=fault('OUTCOME_UNKNOWN');state.uncertainGrant=error;
  await assert.rejects(backend.provision(target()),value=>value===error);
  assert.deepEqual(state.users[0].links,{[groupId]:{rights:131087}});
  assert.equal(count(state,'createAccount'),1);
  assert.equal(count(state,'addAccountToGroup'),1);
  assert.equal(count(state,'listAccounts'),1,'No successful post-grant verification was claimed.');
  assert.equal(count(state,'close'),1);
});

test('failed new-account login stops before granting access and closes the administrator client',async()=>{
  const {state,backend}=harness();state.failures.login=fault('AUTH_FAILED');
  await assert.rejects(backend.provision(target()),hasCode('AUTH_FAILED'));
  assert.equal(count(state,'createAccount'),1);
  assert.equal(count(state,'login'),1);
  assert.equal(count(state,'addAccountToGroup'),0);
  assert.equal(count(state,'close'),1);
});
