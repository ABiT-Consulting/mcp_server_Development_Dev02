import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import path from 'node:path';
import {
  AD_RELEASE_POLICY, AD_REQUIRED_TESTS, AD_IDENTITY_AUTHORIZATION_FIELDS,
  buildAdTransition, parseAdReleaseArguments, validateAdTestEvidence,
  validateAdRollbackState, validateAdActivationEvidence, createAdAttemptReceipt,
  summarizeAdIdentityState, AD_RECOVERY_IDENTITY, reviewAdRecoveryIdentity,
  classifyAdHelperInstallation
} from '../scripts/abit-ad-activate.mjs';
import { AD_VERIFIER, AD_VERIFIER_FILES } from '../src/abit-ad-auth.mjs';

// Pure release fixtures only. No prepare/activate/rollback execution, live files,
// service commands, directory calls, root sockets or native-module patching.
const COMMIT='a'.repeat(40),RUN='12345',OLD_RUN='12340',PLAN='b'.repeat(64);
const APPROVAL='APPROVAL-20261216-AD-01';
const WEB='node_modules/meshcentral/webserver.js',USER='node_modules/meshcentral/meshuser.js';
const runtime=path.resolve('synthetic-existing-private-runtime');
const sha=value=>createHash('sha256').update(value).digest('hex');
const clone=value=>structuredClone(value);
const coded=code=>error=>error?.code===code;

function googleFixture(){
  return {
    settings:{
      cert:'mcp.example.test',port:3896,portBind:'127.0.0.1',agentPort:3897,
      sessionKey:'synthetic-original-native-session-key',cookieIpCheck:true,
      filesPath:path.join(runtime,'server-files'),agentAliasDNS:'mcp.example.test',
      agentDownloads:{enabled:true,fetchReleases:false,checkIntervalHours:0},
      abitDeviceAdmissionDatabase:path.join(runtime,'gateway','auth.sqlite'),
      unrelated:{keep:['original','ordering'],enabled:true}
    },
    domains:{
      '':{title:'ABiT Remote',newAccounts:false},
      console:{
        title:'ABiT Remote Console',newAccounts:false,
        authStrategies:{oidc:{
          issuer:'https://accounts.google.com',
          client:{client_id:'123456789-fixture.apps.googleusercontent.com',client_secret:'synthetic-google-secret-$-literal'},
          custom:{preset:'google'},scope:'openid profile email'
        }},
        passwordRequirements:{min:12,force2factor:true},
        allowedOrigin:['mcp.example.test','127.0.0.1'],agentConfig:['webSocketMaskOverride=1'],
        twoFactorCookieDurationDays:0,unrelated:['preserve','exactly']
      }
    }
  };
}
function evidence(overrides={}){
  return {
    schema:1,phase:'verified',commit:COMMIT,runId:RUN,testExitCode:0,
    testSummary:{tests:400,pass:400,fail:0,skipped:0},
    testFiles:[...AD_REQUIRED_TESTS],baseline:{fixture:'same-reviewed-source'},
    ...overrides
  };
}
function rollbackFixture(){
  const before={
    protectedHashes:{
      'config.json':sha('google-config'),'gateway.env':sha('google-env'),
      'gateway/auth.key':sha('original-auth-key'),'gateway/jobs.key':sha('original-jobs-key'),
      'meshcentral-root-cert-private.key':sha('original-agent-identity-key')
    },
    nativeHashes:{[WEB]:sha('google-web'),[USER]:sha('original-user'),'node_modules/meshcentral/meshagent.js':sha('original-agent-code')},
    identities:{user:{count:1,idsSHA256:sha('original-user'),authorizationSHA256:sha('original-rights')}},
    gatewayUnitSHA256:sha('gateway-unit'),meshUnitSHA256:sha('mesh-unit'),managerEnvironmentSHA256:sha('manager-environment')
  };
  return {before,expected:{
    configSHA256:sha('ad-config'),envSHA256:sha('ad-env'),
    nativeWebSHA256:sha('ad-web'),nativeUserSHA256:sha('ad-user')
  }};
}
const basic=action=>[action,'--expected-commit',COMMIT,'--run-id',RUN];
const approved=action=>[...basic(action),'--approval-reference',APPROVAL,'--reviewed-plan-sha256',PLAN];

test('AD transition preserves all non-auth configuration, original Google secret, session key and device settings',()=>{
  const configuration=googleFixture(),original=clone(configuration);
  const environment='# Existing deployment metadata\r\nABIT_PUBLIC_URL="https://mcp.example.test"\r\nABIT_GOOGLE_CLIENT_ID="synthetic-client"\r\nUNRELATED_LITERAL="dollar-$-backtick-unchanged"\r\n';
  const result=buildAdTransition(configuration,environment,{runtime});
  assert.deepEqual(configuration,original,'the reviewed source object remains unchanged');
  assert.equal(result.configuration.settings.sessionKey,original.settings.sessionKey);
  assert.deepEqual(result.configuration.domains.console.authStrategies,original.domains.console.authStrategies);
  assert.equal(result.configuration.domains.console.authStrategies.oidc.client.client_secret,'synthetic-google-secret-$-literal');
  assert.deepEqual(result.configuration.domains.console.passwordRequirements,original.domains.console.passwordRequirements);
  assert.equal(result.configuration.settings.abitAdLoginAttemptDatabase,original.settings.abitDeviceAdmissionDatabase);
  const restored=clone(result.configuration);
  for(const field of ['auth','abitad','ldapUserKey','ldapUserName','ldapUserEmail','ldapUserRealName','abitad_google_migration'])delete restored.domains.console[field];
  delete restored.settings.abitAdLoginAttemptDatabase;
  assert.deepEqual(restored,original);
  assert.ok(result.environment.startsWith(environment),'existing env bytes remain an exact prefix');
  assert.deepEqual(JSON.parse(result.configurationBytes.toString('utf8')),result.configuration);
  assert.equal(result.environmentBytes.toString('utf8'),result.environment);
  assert.ok(Buffer.isBuffer(result.configurationBytes)&&Buffer.isBuffer(result.environmentBytes));
});
test('transition pins the verified AD realm, NetBIOS identity and immutable domain SID without granting rights',()=>{
  const result=buildAdTransition(googleFixture(),'ABIT_GOOGLE_CLIENT_ID="fixture"\n',{runtime});
  assert.deepEqual(AD_RELEASE_POLICY,{
    realm:'ABITCONS.COM',upnSuffix:'abitcons.com',dcHostname:'devserver16.abitcons.com',
    searchBase:'DC=abitcons,DC=com',domainSid:'S-1-5-21-2761477701-903393555-3608614079',
    netbiosDomain:'ABITCONSULTING',requiredGroupSids:['S-1-5-21-2761477701-903393555-3608614079-513']
  });
  assert.ok(Object.isFrozen(AD_RELEASE_POLICY)&&Object.isFrozen(AD_RELEASE_POLICY.requiredGroupSids));
  const d=result.configuration.domains.console;
  assert.equal(d.auth,'abit-ad');assert.equal(d.abitad_google_migration,true);
  assert.equal(d.abitad.netbios_domain,'ABITCONSULTING');
  assert.equal(d.abitad.domain_sid,AD_RELEASE_POLICY.domainSid);
  assert.deepEqual(d.abitad.required_group_sids,AD_RELEASE_POLICY.requiredGroupSids);
  assert.equal(d.ldapUserKey,'abitImmutableId');assert.equal(d.ldapUserName,'samAccountName');
  assert.equal(d.ldapUserEmail,'userPrincipalName');assert.equal(d.newAccounts,false);
  assert.equal(d.newAccountsRights,undefined);assert.equal(d.ldapSiteAdminGroups,undefined);
  const entries=result.environment.split('\n').filter(line=>line.startsWith('ABIT_AD_')).map(line=>{
    const split=line.indexOf('=');return [line.slice(0,split),JSON.parse(line.slice(split+1))];
  });
  assert.equal(entries.length,9);assert.equal(new Set(entries.map(([name])=>name)).size,9);
  const env=Object.fromEntries(entries);
  assert.equal(env.ABIT_AD_ENABLED,'1');assert.equal(env.ABIT_AD_GOOGLE_MIGRATION,'1');
  assert.equal(env.ABIT_AD_NETBIOS_DOMAIN,'ABITCONSULTING');
  assert.equal(env.ABIT_AD_REQUIRED_GROUP_SIDS,AD_RELEASE_POLICY.domainSid+'-513');
});
test('transition refuses existing AD, Entra, directory mappings and ambiguous provider state',()=>{
  for(const change of [
    c=>{c.domains.console.auth='abit-ad';},
    c=>{c.domains.console.auth='ldap';},
    c=>{c.domains.console.abitad={};},
    c=>{c.domains.console.authStrategies.oidc.custom.preset='azure';},
    c=>{delete c.domains.console.authStrategies;},
    c=>{c.settings.abitAdLoginAttemptDatabase=path.join(runtime,'other','auth.sqlite');},
    c=>{c.settings.ABITADUnexpected=true;},
    c=>{c.domains.console.ldapUserKey='mail';},
    c=>{c.domains.console.abitad_google_migration=true;}
  ]){
    const input=googleFixture();change(input);const before=clone(input);
    assert.throws(()=>buildAdTransition(input,'ABIT_GOOGLE_CLIENT_ID="fixture"\n',{runtime}));
    assert.deepEqual(input,before);
  }
  for(const line of ['ABIT_AD_ENABLED=0','ABIT_AD_ENABLED=1','  ABIT_AD_REALM="ABITCONS.COM"','ABIT_ENTRA_CLIENT_ID="fixture"','ABIT_ENTRA_TENANT_ID="fixture"']){
    assert.throws(()=>buildAdTransition(googleFixture(),'UNRELATED=1\n'+line+'\n',{runtime}),coded('GOOGLE_SOURCE_REQUIRED'));
  }
  for(const input of [null,[],0,'configuration'])assert.throws(()=>buildAdTransition(input,'',{runtime}),coded('GOOGLE_SOURCE_REQUIRED'));
});
test('transition handles existing final newline without rewriting unrelated environment bytes',()=>{
  for(const environment of ['UNRELATED="original"', 'UNRELATED="original"\n', 'UNRELATED="original"\r\n', '# ABIT_AD_ENABLED is documentation only\nUNRELATED="original"\n']){
    const result=buildAdTransition(googleFixture(),environment,{runtime});
    const prefix=environment+(environment.endsWith('\n')?'':'\n');
    assert.ok(result.environment.startsWith(prefix+'# Reviewed company AD sign-in;'));
    assert.equal(result.environment.split('ABIT_AD_ENABLED="1"').length-1,1);
  }
});
test('release parser accepts only explicit source, run and action-specific approval tuples',()=>{
  assert.deepEqual(parseAdReleaseArguments(basic('--prepare')),{action:'--prepare',values:{expectedCommit:COMMIT,runId:RUN}});
  assert.deepEqual(parseAdReleaseArguments(approved('--activate')),{action:'--activate',values:{
    expectedCommit:COMMIT,runId:RUN,approvalReference:APPROVAL,reviewedPlanSha256:PLAN
  }});
  assert.deepEqual(parseAdReleaseArguments([...approved('--rollback'),'--activation-run-id',OLD_RUN]),{action:'--rollback',values:{
    expectedCommit:COMMIT,runId:RUN,approvalReference:APPROVAL,reviewedPlanSha256:PLAN,activationRunId:OLD_RUN
  }});
});
test('prepare rejects all mutation extras and parser rejects duplicate, unknown or injected arguments',()=>{
  for(const extras of [
    ['--approval-reference',APPROVAL],['--reviewed-plan-sha256',PLAN],['--activation-run-id',OLD_RUN],
    ['--approval-reference',''],['--unknown','value'],['--run-id',RUN],['--expected-commit',COMMIT]
  ])assert.throws(()=>parseAdReleaseArguments([...basic('--prepare'),...extras]));
  for(const argv of [
    [],['--unknown'],['--activate'],['--prepare','--expected-commit'],
    [...basic('--prepare'),'--run-id'],['--prepare','--expected-commit','a'.repeat(39),'--run-id',RUN],
    ['--prepare','--expected-commit',COMMIT.toUpperCase(),'--run-id',RUN],
    ['--prepare','--expected-commit',COMMIT+';touch /tmp/fixture','--run-id',RUN],
    ['--prepare','--expected-commit',COMMIT,'--run-id','1;fixture'],
    ['--prepare','--expected-commit',COMMIT,'--run-id','1\n'],
    ['--prepare','--expected-commit',COMMIT,'--run-id','1'.repeat(17)]
  ])assert.throws(()=>parseAdReleaseArguments(argv));
});
test('activation and rollback require canonical approval, exact plan hash and original rollback run',()=>{
  for(const reference of ['', 'short','https://example.test/approval','APPROVAL value','APPROVAL\n','APPROVAL;fixture','A'.repeat(129)]){
    const argv=approved('--activate');argv[argv.indexOf('--approval-reference')+1]=reference;
    assert.throws(()=>parseAdReleaseArguments(argv),coded('PRODUCTION_SECURITY_APPROVAL_REQUIRED'));
  }
  for(const hash of ['',PLAN.toUpperCase(),'b'.repeat(63),PLAN+'\n']){
    const argv=approved('--activate');argv[argv.indexOf('--reviewed-plan-sha256')+1]=hash;
    assert.throws(()=>parseAdReleaseArguments(argv),coded('PRODUCTION_SECURITY_APPROVAL_REQUIRED'));
  }
  assert.throws(()=>parseAdReleaseArguments([...approved('--activate'),'--activation-run-id',OLD_RUN]),coded('ACTIVATION_ARGUMENT_INVALID'));
  assert.throws(()=>parseAdReleaseArguments(approved('--rollback')),coded('ORIGINAL_ACTIVATION_REQUIRED'));
  for(const value of ['', 'original-run', OLD_RUN+'\n','1'.repeat(17)]){
    assert.throws(()=>parseAdReleaseArguments([...approved('--rollback'),'--activation-run-id',value]),coded('ORIGINAL_ACTIVATION_REQUIRED'));
  }
});
test('AD evidence requires successful exact-source CI containing every mandatory release regression',()=>{
  const input=evidence(),before=clone(input);
  assert.equal(validateAdTestEvidence(input,{expectedCommit:COMMIT,runId:RUN}),true);
  assert.deepEqual(input,before);
  for(const change of [
    c=>{c.schema=2;},c=>{c.phase='tests_finished';},c=>{c.pipelineFailureCode='TEST_FAILED';},
    c=>{c.commit='c'.repeat(40);},c=>{c.runId=OLD_RUN;},c=>{c.testExitCode=1;},
    c=>{c.testSummary.fail=1;},c=>{c.testSummary.pass=0;},c=>{delete c.testSummary;},c=>{delete c.testFiles;}
  ]){
    const candidate=evidence();change(candidate);
    assert.throws(()=>validateAdTestEvidence(candidate,{expectedCommit:COMMIT,runId:RUN}),coded('VERIFIED_AD_CI_REQUIRED'));
  }
  for(const missing of AD_REQUIRED_TESTS){
    assert.throws(()=>validateAdTestEvidence(evidence({testFiles:AD_REQUIRED_TESTS.filter(name=>name!==missing)}),{expectedCommit:COMMIT,runId:RUN}),coded('VERIFIED_AD_CI_REQUIRED'),missing);
  }
});
test('rollback binds the approved old plan and immutable tested-CI snapshot even if the outer CI later fails',()=>{
  const snapshot=evidence({runId:OLD_RUN}),snapshotHash=sha(JSON.stringify(snapshot));
  const original={schema:1,phase:'activation_outcome_unverified',sourceCommit:COMMIT,runId:OLD_RUN,
    planRunId:'12339',planSha256:PLAN,mutationAttempted:true,ciEvidence:{sha256:snapshotHash}};
  const options={expectedCommit:COMMIT,activationRunId:OLD_RUN,reviewedPlanSha256:PLAN,snapshotSha256:snapshotHash};
  const inputs=clone({snapshot,original});
  const laterOuterCI={...clone(snapshot),pipelineFailureCode:'AD_ACTIVATE_NOT_VERIFIED_INSPECT_PRIVATE_RECEIPT'};
  assert.equal(validateAdActivationEvidence(original,snapshot,options),true);
  assert.throws(()=>validateAdActivationEvidence(original,laterOuterCI,{...options,snapshotSha256:sha(JSON.stringify(laterOuterCI))}),coded('VERIFIED_AD_CI_REQUIRED'));
  assert.deepEqual({snapshot,original},inputs,'rollback reads retained proof instead of mutating it');
  for(const [key,value]of [['reviewedPlanSha256','c'.repeat(64)],['activationRunId',RUN],['expectedCommit','d'.repeat(40)],['snapshotSha256','e'.repeat(64)]]){
    assert.throws(()=>validateAdActivationEvidence(original,snapshot,{...options,[key]:value}));
  }
  for(const change of [
    c=>{c.mutationAttempted=false;},c=>{c.planSha256='f'.repeat(64);},
    c=>{c.sourceCommit='f'.repeat(40);},c=>{c.runId=RUN;},c=>{c.ciEvidence.sha256='f'.repeat(64);},
    c=>{c.planRunId=OLD_RUN;},c=>{c.planRunId='not-a-reviewed-run';},c=>{delete c.planRunId;}
  ]){
    const candidate=clone(original);change(candidate);
    assert.throws(()=>validateAdActivationEvidence(candidate,snapshot,options),coded('ORIGINAL_ACTIVATION_EVIDENCE_REQUIRED'));
  }
});
test('rollback accepts only known partial config/native combinations while retaining new identities',()=>{
  const plan=rollbackFixture(),before=clone(plan);
  for(let mask=0;mask<16;mask++){
    const state=clone(plan.before);
    if(mask&1)state.protectedHashes['config.json']=plan.expected.configSHA256;
    if(mask&2)state.protectedHashes['gateway.env']=plan.expected.envSHA256;
    if(mask&4)state.nativeHashes[WEB]=plan.expected.nativeWebSHA256;
    if(mask&8)state.nativeHashes[USER]=plan.expected.nativeUserSHA256;
    state.identities.user={count:2,idsSHA256:sha('original-user plus newly verified AD SID'),authorizationSHA256:sha('current authorized identities')};
    const preserved=clone(state);
    assert.equal(validateAdRollbackState(plan,state),true,mask);
    assert.deepEqual(state,preserved,'authorization/identity state is validated, never rewound');
  }
  assert.deepEqual(plan,before);
});
test('rollback refuses unknown native/config bytes or any unrelated key, unit or manager drift',()=>{
  const plan=rollbackFixture();
  for(const [change,code]of [
    [s=>{s.protectedHashes['config.json']=sha('unknown config');},'UNKNOWN_CONFIGURATION_ROLLBACK_BLOCKED'],
    [s=>{s.protectedHashes['gateway.env']=sha('unknown env');},'UNKNOWN_CONFIGURATION_ROLLBACK_BLOCKED'],
    [s=>{s.nativeHashes[WEB]=sha('unreviewed webserver');},'UNKNOWN_NATIVE_ROLLBACK_BLOCKED'],
    [s=>{s.nativeHashes[USER]=sha('unreviewed meshuser');},'UNKNOWN_NATIVE_ROLLBACK_BLOCKED'],
    [s=>{s.protectedHashes['gateway/auth.key']=sha('changed original key');},'PROTECTED_ROLLBACK_STATE_CHANGED'],
    [s=>{s.protectedHashes['gateway/jobs.key']=sha('changed job key');},'PROTECTED_ROLLBACK_STATE_CHANGED'],
    [s=>{s.protectedHashes['meshcentral-root-cert-private.key']=sha('changed device identity');},'PROTECTED_ROLLBACK_STATE_CHANGED'],
    [s=>{s.nativeHashes['node_modules/meshcentral/meshagent.js']=sha('changed agent code');},'PROTECTED_ROLLBACK_STATE_CHANGED'],
    [s=>{s.gatewayUnitSHA256=sha('changed unit');},'PROTECTED_ROLLBACK_STATE_CHANGED'],
    [s=>{s.meshUnitSHA256=sha('changed unit');},'PROTECTED_ROLLBACK_STATE_CHANGED'],
    [s=>{s.managerEnvironmentSHA256=sha('changed manager environment');},'PROTECTED_ROLLBACK_STATE_CHANGED'],
    [s=>{delete s.protectedHashes['gateway/auth.key'];},'PROTECTED_ROLLBACK_STATE_CHANGED'],
    [s=>{s.protectedHashes['unexpected']=sha('new protected path');},'PROTECTED_ROLLBACK_STATE_CHANGED']
  ]){
    const state=clone(plan.before);change(state);const preserved=clone(state);
    assert.throws(()=>validateAdRollbackState(plan,state),coded(code));
    assert.deepEqual(state,preserved);
  }
});
test('duplicate activation or rollback receipt creation preserves existing evidence and never returns update authority',()=>{
  for(const action of ['activation','rollback']){
    const filename='fixture-'+action+'-receipt.json';
    const existing=Buffer.from('{\n  "phase": "original_verified_receipt", "mutationAttempted": true\n}\n');
    const storage=new Map([
      [filename,Buffer.from(existing)],['config.json',Buffer.from('existing-config')],
      ['auth.sqlite',Buffer.from('existing-auth-rows')],['auth.key',Buffer.from('existing-key')],
      ['services',Buffer.from('existing-service-state')]
    ]);
    const before=[...storage].map(([name,data])=>[name,Buffer.from(data)]),calls=[];
    const writer=(target,record,exclusive=false)=>{
      calls.push({target,exclusive});
      if(exclusive&&storage.has(target))throw Object.assign(new Error('Already exists'),{code:'EEXIST'});
      storage.set(target,Buffer.from(JSON.stringify(record)+'\n'));
    };
    let owned;
    try{owned=createAdAttemptReceipt(filename,{phase:'preflight',mutationAttempted:false},{writer});assert.fail('Duplicate receipt was accepted');}
    catch(error){
      assert.equal(error.code,'EEXIST');
      // Matches the release error path: ownership exists only after exclusive create.
      if(owned)owned.update({phase:'preflight_failed'});
    }
    assert.equal(owned,undefined);assert.deepEqual(calls,[{target:filename,exclusive:true}]);
    assert.deepEqual([...storage],before,'no earlier receipt, DB, key, config or service state is overwritten');
  }
});
test('owned receipt updates remain scoped to the newly created attempt',()=>{
  const calls=[],storage=new Map(),filename='fixture-new-attempt.json';
  const writer=(target,record,exclusive=false)=>{
    assert.equal(target,filename);
    if(exclusive&&storage.has(target))throw Object.assign(new Error('exists'),{code:'EEXIST'});
    calls.push({target,exclusive,phase:record.phase});storage.set(target,JSON.stringify(record));
  };
  const owned=createAdAttemptReceipt(filename,{phase:'preflight',mutationAttempted:false},{writer});
  assert.ok(Object.isFrozen(owned));
  owned.update({phase:'activation_outcome_unverified',mutationAttempted:true,originalCommandsReplayed:false});
  assert.deepEqual(calls,[
    {target:filename,exclusive:true,phase:'preflight'},
    {target:filename,exclusive:false,phase:'activation_outcome_unverified'}
  ]);
  assert.equal(JSON.parse(storage.get(filename)).originalCommandsReplayed,false);
});
test('identity proof follows latest NeDB records and detects authorization drift without treating heartbeats as identity changes',()=>{
  const user='user/console/~ad:S-1-5-21-111-222-333-1001',node='node/console/device',mesh='mesh/console/group',group='ugrp/console/operators';
  const records=[
    {_id:user,type:'user',domain:'console',siteadmin:0,links:{[mesh]:{rights:131080}}},
    {_id:mesh,type:'mesh',domain:'console',links:{[user]:{rights:131080}},creatorid:user},
    {_id:node,type:'node',domain:'console',meshid:mesh,links:{}},
    {_id:group,type:'ugrp',domain:'console',links:{[mesh]:{rights:131080}}}
  ];
  const raw=rows=>rows.map(row=>JSON.stringify(row)).join('\n')+'\n';
  const baseline=summarizeAdIdentityState(raw(records));
  for(const type of ['node','mesh','user','ugrp'])assert.equal(baseline[type].count,1);
  for(const key of ['siteadmin','links','meshid','realms','groups'])assert.ok(AD_IDENTITY_AUTHORIZATION_FIELDS.includes(key));
  const heartbeat={...records[2],lastconnect:9999999999,name:'Display-only rename',agent:{ver:999},conn:1};
  assert.deepEqual(summarizeAdIdentityState(raw([...records,heartbeat])),baseline);
  assert.deepEqual(summarizeAdIdentityState(raw([...records,{_id:node,$$deleted:true},records[2]])),baseline);
  const deleted=summarizeAdIdentityState(raw([...records,{_id:node,$$deleted:true}]));
  assert.equal(deleted.node.count,0);assert.notEqual(deleted.node.idsSHA256,baseline.node.idsSHA256);
  for(const [index,change,type]of [
    [0,r=>{r.siteadmin=4294967295;},'user'],
    [0,r=>{r.links[mesh].rights=4294967295;},'user'],
    [1,r=>{r.links[user].rights=8;},'mesh'],
    [2,r=>{r.meshid='mesh/console/different';},'node'],
    [3,r=>{r.links[mesh].rights=4294967295;},'ugrp']
  ]){
    const updated=clone(records[index]);change(updated);
    const proof=summarizeAdIdentityState(raw([...records,updated]));
    assert.equal(proof[type].count,baseline[type].count);
    assert.equal(proof[type].idsSHA256,baseline[type].idsSHA256);
    assert.notEqual(proof[type].authorizationSHA256,baseline[type].authorizationSHA256);
  }
  const reordered=records.map(record=>Object.fromEntries(Object.entries(record).reverse())).reverse();
  assert.deepEqual(summarizeAdIdentityState(raw(reordered)),baseline,'serialization key order is not an authorization change');
});


const recoveryRows=rows=>rows.map(row=>JSON.stringify(row)).join('\n')+'\n';
function recoveryFixture(overrides={}){
  return {_id:AD_RECOVERY_IDENTITY,type:'user',domain:'console',name:'imran',siteadmin:0xffffffff,
    hash:'synthetic-private-password-hash',salt:'synthetic-private-password-salt',
    passtype:1,passtag:'synthetic-password-tag',passchange:1234,...overrides};
}
function enrolledRecoveryFixture(){
  return recoveryFixture({
    otpsecret:'SYNTHETICTOTPSECRETFIXTURE',
    otphkeys:[{type:3,keyId:'synthetic-hardware-id',publicKey:'synthetic-hardware-public-key',counter:7}],
    otpduo:{registration:'synthetic-duo-registration'},otpdev:'node/console/synthetic-factor-device',
    otpkeys:{keys:[{p:'synthetic-private-backup-code',u:false}]},
    phone:'+10000000000',msghandle:'synthetic-messaging-handle',email:'recovery-fixture@example.test',
    emailVerified:true,otpekey:{d:111,k:'synthetic-current-email-code'}
  });
}

test('recovery preflight permits only the existing local imran identity with mandatory MFA and does not claim a verified login',()=>{
  const user=recoveryFixture(),configuration=googleFixture(),before=clone({user,configuration});
  const result=reviewAdRecoveryIdentity(recoveryRows([user]),configuration);
  assert.equal(AD_RECOVERY_IDENTITY,'user/console/imran');
  assert.equal(result.userId,AD_RECOVERY_IDENTITY);
  assert.equal(result.present,true);assert.equal(result.localCredentialPresent,true);
  assert.equal(result.disabled,false);assert.equal(result.settingsLocked,false);
  assert.equal(result.mandatoryMfaPolicy,true);assert.equal(result.recoveryEligible,true);
  assert.equal(result.mfaEnrollmentRecorded,false,'unenrolled recovery remains eligible for the protected existing setup flow');
  assert.equal(result.realUserRecoverySignInVerified,false);
  assert.match(result.stableCredentialMfaSHA256,/^[a-f0-9]{64}$/);
  assert.deepEqual({user,configuration},before,'preflight changes no account, factor, right or configuration');
  const normal=reviewAdRecoveryIdentity(recoveryRows([recoveryFixture({siteadmin:0})]),configuration);
  assert.equal(normal.recoveryEligible,true,'eligibility neither creates nor requires administrator rights');
  const lower=clone(configuration);
  lower.domains.console.passwordrequirements=lower.domains.console.passwordRequirements;
  delete lower.domains.console.passwordRequirements;
  assert.deepEqual(reviewAdRecoveryIdentity(recoveryRows([user]),lower),result);
});
test('recovery preflight rejects other identities, missing local credentials, disabled or settings-locked accounts and disabled MFA policy',()=>{
  for(const change of [
    u=>{u._id='user/console/another-admin';},u=>{u._id='user/other/imran';},
    u=>{u._id='user/console/IMRAN';},u=>{u._id='user/console/~oidc:synthetic-google-subject';},
    u=>{u._id='user/console/~ad:S-1-5-21-111-222-333-1001';},
    u=>{u.type='node';},u=>{u.domain='other';},u=>{delete u.hash;},
    u=>{u.hash='';},u=>{u.hash=['synthetic'];},u=>{delete u.salt;},u=>{u.salt='';},
    u=>{u._CRYPT='synthetic-encrypted-record';},u=>{u.deleted=true;},u=>{u.disabled=true;},
    u=>{u.siteadmin=32;},u=>{u.siteadmin=1024;},u=>{u.siteadmin=-1;},
    u=>{u.siteadmin=3.5;},u=>{u.siteadmin=0x100000000;},u=>{u.siteadmin='4294967295';}
  ]){
    const user=recoveryFixture();change(user);
    assert.throws(()=>reviewAdRecoveryIdentity(recoveryRows([user]),googleFixture()),coded('EXISTING_RECOVERY_IDENTITY_NOT_ELIGIBLE'));
  }
  for(const change of [
    c=>{c.settings.no2FactorAuth=true;},c=>{c.settings.no2factorauth=true;},
    c=>{c.domains.console.passwordRequirements.force2factor=false;},
    c=>{delete c.domains.console.passwordRequirements.force2factor;},
    c=>{delete c.domains.console.passwordRequirements;},c=>{delete c.domains.console;}
  ]){
    const configuration=googleFixture();change(configuration);
    assert.throws(()=>reviewAdRecoveryIdentity(recoveryRows([recoveryFixture()]),configuration),coded('EXISTING_RECOVERY_IDENTITY_NOT_ELIGIBLE'));
  }
});
test('recovery snapshot follows exact-ID NeDB updates and tombstones while rollback inspection never repairs an ineligible account',()=>{
  const original=recoveryFixture(),changed=recoveryFixture({hash:'synthetic-new-private-hash'});
  const first=reviewAdRecoveryIdentity(recoveryRows([original]),googleFixture());
  const latest=reviewAdRecoveryIdentity(recoveryRows([original,changed,{_id:'user/console/other',type:'user'}]),googleFixture());
  assert.notEqual(latest.stableCredentialMfaSHA256,first.stableCredentialMfaSHA256);
  const deleted=recoveryRows([original,{_id:AD_RECOVERY_IDENTITY,$$deleted:true}]);
  assert.throws(()=>reviewAdRecoveryIdentity(deleted,googleFixture()),coded('EXISTING_RECOVERY_IDENTITY_NOT_ELIGIBLE'));
  const observed=reviewAdRecoveryIdentity(deleted,googleFixture(),{requireEligible:false});
  assert.equal(observed.present,false);assert.equal(observed.recoveryEligible,false);
  assert.equal(observed.realUserRecoverySignInVerified,false);
  assert.deepEqual(reviewAdRecoveryIdentity(recoveryRows([original,{_id:AD_RECOVERY_IDENTITY,$$deleted:true},original]),googleFixture()),first);
  const locked=reviewAdRecoveryIdentity(recoveryRows([recoveryFixture({siteadmin:32})]),googleFixture(),{requireEligible:false});
  assert.equal(locked.disabled,true);assert.equal(locked.recoveryEligible,false);
  assert.throws(()=>reviewAdRecoveryIdentity('',googleFixture()),coded('EXISTING_RECOVERY_IDENTITY_NOT_ELIGIBLE'));
});
test('recovery private digest detects credential and factor changes without returning secret material',()=>{
  const original=enrolledRecoveryFixture(),raw=recoveryRows([original]);
  const baseline=reviewAdRecoveryIdentity(raw,googleFixture());
  assert.equal(baseline.mfaEnrollmentRecorded,true);assert.equal(baseline.mfaEnrollment.totp,true);
  assert.equal(baseline.mfaEnrollment.hardwareKeys,1);
  assert.deepEqual(Object.keys(baseline).sort(),[
    'schema','userId','present','localCredentialPresent','disabled','settingsLocked',
    'mandatoryMfaPolicy','recoveryEligible','mfaEnrollment','mfaEnrollmentRecorded',
    'stableCredentialMfaSHA256','realUserRecoverySignInVerified'
  ].sort());
  const exported=JSON.stringify(baseline);
  for(const secret of [original.hash,original.salt,original.passtag,original.otpsecret,
    original.otphkeys[0].keyId,original.otphkeys[0].publicKey,original.otpkeys.keys[0].p,
    original.otpduo.registration,original.otpdev,original.phone,original.msghandle,
    original.email,original.otpekey.k])assert.ok(!exported.includes(secret),'only safe metadata and the private digest are returned');
  for(const change of [
    u=>{u.hash+='changed';},u=>{u.salt+='changed';},u=>{u.passtype=2;},u=>{u.passtag+='changed';},
    u=>{u.passchange++;},u=>{u.otpsecret+='CHANGED';},u=>{delete u.otpsecret;},
    u=>{u.otphkeys[0].publicKey+='changed';},u=>{u.otphkeys[0].keyId+='changed';},
    u=>{u.otphkeys.push({type:3,keyId:'synthetic-new-key',publicKey:'synthetic-new-material',counter:0});},
    u=>{u.otpkeys.keys[0].p+='changed';},u=>{u.otpduo.registration+='changed';},
    u=>{u.otpdev+='changed';},u=>{u.phone='+10000000001';},u=>{u.msghandle+='changed';},
    u=>{u.email='other-fixture@example.test';},u=>{u.emailVerified=false;},u=>{delete u.otpekey;}
  ]){
    const changed=clone(original);change(changed);
    assert.notEqual(reviewAdRecoveryIdentity(recoveryRows([changed]),googleFixture()).stableCredentialMfaSHA256,baseline.stableCredentialMfaSHA256);
  }
  assert.equal(recoveryRows([original]),raw);
});
test('recovery digest ignores activity, delivery challenges, hardware counters and consumed backup-code flags',()=>{
  const original=enrolledRecoveryFixture(),baseline=reviewAdRecoveryIdentity(recoveryRows([original]),googleFixture());
  const activity=clone(original);
  Object.assign(activity,{login:9999,lastaccess:9998,lastconnect:9997,
    otpekey:{d:222,k:'different-transient-email-code'},
    otpsms:{d:333,k:'transient-sms-code'},otpmsg:{d:444,k:'transient-messenger-code'}});
  activity.otphkeys[0].counter=12345;
  activity.otpkeys.keys[0].u=true;
  assert.deepEqual(reviewAdRecoveryIdentity(recoveryRows([activity]),googleFixture()),baseline);
  const reordered=Object.fromEntries(Object.entries(activity).reverse());
  reordered.otphkeys[0]=Object.fromEntries(Object.entries(reordered.otphkeys[0]).reverse());
  assert.deepEqual(reviewAdRecoveryIdentity(recoveryRows([reordered]),googleFixture()),baseline);
  assert.equal(baseline.realUserRecoverySignInVerified,false);
});

const PREVIOUS_HELPER_SHA256='e68b5f6c981daeca049a4233c04f8e1c9ff6d9e2ce67c2a3d998a19aaa6e4113';
function installedHelperFixture(){
  return [
    {path:AD_VERIFIER.helper,exists:true,regular:true,uid:0,gid:0,mode:0o755,sha256:AD_VERIFIER.sha256},
    ...AD_VERIFIER_FILES.map(item=>({path:item.path,exists:true,regular:true,uid:0,gid:0,mode:0o644,sha256:item.sha256}))
  ];
}
test('protected-helper preparation distinguishes absent, exact current and the reviewed installed predecessor without changing evidence',()=>{
  const current=installedHelperFixture(),previous=clone(current),absent=current.map(({path})=>({path,exists:false}));
  previous[0].sha256=PREVIOUS_HELPER_SHA256;
  assert.notEqual(AD_VERIFIER.sha256,PREVIOUS_HELPER_SHA256,'the reviewed correction must have a distinct helper pin');
  for(const [observed,expected]of [[absent,'install'],[current,'current'],[previous,'upgrade']]){
    const before=clone(observed);
    assert.equal(classifyAdHelperInstallation(observed),expected);
    assert.deepEqual(observed,before,'classification is read-only and cannot repair a partial installation');
  }
});
test('protected-helper preparation rejects missing, duplicate, foreign or unsafe artifact metadata before offering an administrator action',()=>{
  const mutations=[
    a=>{a.pop();},a=>{a.push({...a[0]});},a=>{a[1]={...a[0]};},
    a=>{a[0].path='/usr/local/libexec/unreviewed-helper';},
    a=>{a[0].exists='true';},a=>{delete a[0].exists;},
    a=>{a[0].regular=false;},a=>{delete a[0].regular;},
    a=>{a[0].uid=722237112;},a=>{a[0].gid=722237112;},
    a=>{a[0].mode=0o777;},a=>{a[1].mode=0o666;},
    a=>{a[0].sha256=sha('unreviewed helper');},a=>{a[0].sha256=a[0].sha256.toUpperCase();},
    a=>{a[1].sha256=sha('unreviewed unit');},
    a=>{a[1]={path:a[1].path,exists:false};}
  ];
  for(const mutate of mutations){
    const observed=installedHelperFixture();mutate(observed);const before=clone(observed);
    assert.throws(()=>classifyAdHelperInstallation(observed),coded('AD_HELPER_INSTALLATION_REQUIRES_RECONCILIATION'));
    assert.deepEqual(observed,before);
  }
  for(const invalid of [null,{},[],undefined]){
    assert.throws(()=>classifyAdHelperInstallation(invalid),coded('AD_HELPER_INSTALLATION_REQUIRES_RECONCILIATION'));
  }
});
test('protected-helper upgrade requires every unchanged unit and only the exact previously reviewed helper',()=>{
  for(const mutate of [
    a=>{a[0].sha256=sha('a different old helper');},
    a=>{a[2].sha256=sha('same helper with different service');},
    a=>{a[3]={path:a[3].path,exists:false};},
    a=>{a[4].uid=722237112;},a=>{a[5].mode=0o600;}
  ]){
    const observed=installedHelperFixture();observed[0].sha256=PREVIOUS_HELPER_SHA256;mutate(observed);
    assert.throws(()=>classifyAdHelperInstallation(observed),coded('AD_HELPER_INSTALLATION_REQUIRES_RECONCILIATION'));
  }
});
