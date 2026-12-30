/**
 * Reviewed one-time Google -> company AD migration and exact rollback.
 * --prepare only writes private review artifacts. It never installs helpers,
 * initializes an auth schema, patches native modules or controls services.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { captureCIBaseline, releaseGuards as g } from './abit-remote-activate.mjs';
import { adNativeConfiguration } from '../src/abit-ad-profile.mjs';
import { AD_VERIFIER, AD_VERIFIER_FILES, verifyAdRuntime, createAdPrincipalResolver, checkAdAccountStatus } from '../src/abit-ad-auth.mjs';
import { prepareAdLoginBudget, assertAdLoginBudget } from '../src/abit-ad-login-budget.mjs';
import { validateMeshConfiguration, preflightMesh } from './abit-mesh-start.mjs';
import { MESH_AD_PATCH, applyAdPatch, patchMeshAdSource, patchMeshAdUserSource } from './abit-mesh-ad-patch.mjs';

export const AD_RELEASE_POLICY = Object.freeze({
  realm: 'ABITCONS.COM', upnSuffix: 'abitcons.com', dcHostname: 'devserver16.abitcons.com',
  searchBase: 'DC=abitcons,DC=com', domainSid: 'S-1-5-21-2761477701-903393555-3608614079',
  netbiosDomain: 'ABITCONSULTING',
  requiredGroupSids: Object.freeze(['S-1-5-21-2761477701-903393555-3608614079-513']),
});
export const AD_REQUIRED_TESTS = Object.freeze([
  'tests/abit-ad-auth.test.mjs', 'tests/abit-ad-authorization.test.mjs',
  'tests/abit-ad-native.test.mjs', 'tests/abit-ad-signin.test.mjs',
  'tests/abit-ad-verifier.test.mjs', 'tests/abit-ad-login-budget.test.mjs',
  'tests/abit-ad-install.test.mjs', 'tests/abit-ad-activation.test.mjs',
  'tests/abit-agent-proxy.test.mjs', 'tests/abit-console-proxy.test.mjs',
  'tests/abit-remote-auth-browser.test.mjs',
]);
const GATEWAY = 'abit-remote-gateway.service', MESH = 'abit-remote-mesh.service';
const WEB = 'node_modules/meshcentral/webserver.js', USER = 'node_modules/meshcentral/meshuser.js';
const MUTABLE_PROTECTED = new Set(['config.json', 'gateway.env']);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const equal = (left,right) => JSON.stringify(left) === JSON.stringify(right);
class AdReleaseError extends Error { constructor(code) { super(code); this.code = code; } }
const requireValue = (ok,code) => { if (!ok) throw new AdReleaseError(code); };
const errorCode = error => typeof error?.code==='string' && /^[A-Z][A-Z0-9_]{2,79}$/.test(error.code) ? error.code : 'AD_RELEASE_FAILED';
const canonicalRun = value => typeof value === 'string' && /^[0-9]{1,16}$/.test(value);
const canonicalCommit = value => typeof value === 'string' && /^[a-f0-9]{40}$/.test(value);
const approval = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{5,127}$/.test(value);
const quoted = value => "'" + String(value).replaceAll("'", "'\"'\"'") + "'";


export const AD_HELPER_PREVIOUS = Object.freeze({
  sourceCommit:'e64ded323f7c7a190a3fea624592958a756d1b54',ciRunId:'11228',
  receipt:'/var/lib/abit-ad-install-11228-e64ded323f7c.json',
  helperSHA256:'e68b5f6c981daeca049a4233c04f8e1c9ff6d9e2ce67c2a3d998a19aaa6e4113',
});
export const AD_HELPER_INSTALLATION_ARTIFACTS = Object.freeze([
  Object.freeze({path:AD_VERIFIER.helper,sha256:AD_VERIFIER.sha256,mode:0o755}),
  ...AD_VERIFIER_FILES.map(item=>Object.freeze({path:item.path,sha256:item.sha256,mode:0o644})),
]);

export function classifyAdHelperInstallation(observed) {
  const code='AD_HELPER_INSTALLATION_REQUIRES_RECONCILIATION';
  requireValue(Array.isArray(observed) && observed.length===AD_HELPER_INSTALLATION_ARTIFACTS.length,code);
  const byPath=new Map(observed.map(item=>[item?.path,item]));
  requireValue(byPath.size===observed.length && AD_HELPER_INSTALLATION_ARTIFACTS.every(item=>byPath.has(item.path)),code);
  if(observed.every(item=>item.exists===false))return 'install';
  requireValue(AD_HELPER_INSTALLATION_ARTIFACTS.every(item=>{
    const actual=byPath.get(item.path);
    return actual.exists===true && actual.regular===true && actual.uid===0 && actual.gid===0 &&
      actual.mode===item.mode && /^[a-f0-9]{64}$/.test(actual.sha256||'');
  }),code);
  if(AD_HELPER_INSTALLATION_ARTIFACTS.every(item=>byPath.get(item.path).sha256===item.sha256))return 'current';
  requireValue(AD_HELPER_INSTALLATION_ARTIFACTS.every(item=>byPath.get(item.path).sha256===
    (item.path===AD_VERIFIER.helper?AD_HELPER_PREVIOUS.helperSHA256:item.sha256)),code);
  return 'upgrade';
}

function helperInstallation() {
  const observed=AD_HELPER_INSTALLATION_ARTIFACTS.map(item=>{
    let descriptor;
    try {
      g.noLinks(item.path);
      descriptor=fs.openSync(item.path,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
      const info=fs.fstatSync(descriptor);
      requireValue(info.isFile() && info.nlink===1 && info.size>0 && info.size<=131072,
        'AD_HELPER_INSTALLATION_REQUIRES_RECONCILIATION');
      const content=Buffer.alloc(info.size+1),count=fs.readSync(descriptor,content,0,content.length,0),after=fs.fstatSync(descriptor);
      requireValue(count===info.size && info.size===after.size && info.mtimeMs===after.mtimeMs && info.ctimeMs===after.ctimeMs,
        'AD_HELPER_INSTALLATION_REQUIRES_RECONCILIATION');
      return {path:item.path,exists:true,regular:true,uid:info.uid,gid:info.gid,mode:info.mode&0o777,sha256:sha(content.subarray(0,count))};
    } catch(error) {
      if(error.code==='ENOENT')return {path:item.path,exists:false};
      throw error;
    } finally {if(descriptor!==undefined)fs.closeSync(descriptor);}
  });
  const action=classifyAdHelperInstallation(observed);
  if(action==='upgrade'){
    g.noLinks(AD_HELPER_PREVIOUS.receipt);
    const info=fs.lstatSync(AD_HELPER_PREVIOUS.receipt);
    requireValue(info.isFile() && info.nlink===1 && info.uid===0 && info.gid===0 &&
      (info.mode&0o777)===0o600 && info.size>0 && info.size<=1048576,'PRIOR_ROOT_INSTALL_RECEIPT_REQUIRED');
  }
  return {action,observed,...(action==='upgrade'?{previous:AD_HELPER_PREVIOUS}:{})};
}

function names(runId,commit) {
  requireValue(canonicalRun(runId) && canonicalCommit(commit),'RELEASE_ID_REQUIRED');
  const prefix=path.join(g.runtime,'ar-ad-'+runId+'-'+commit.slice(0,12));
  return {plan:prefix+'.plan.json',configBefore:prefix+'.config.before.json',configAfter:prefix+'.config.after.json',
    envBefore:prefix+'.gateway.before.env',envAfter:prefix+'.gateway.after.env',
    administrator:prefix+'.administrator-command.txt'};
}
function bytes(filename,maximum=2*1024*1024) {
  g.noLinks(filename);const info=g.regularFile(filename,{privateFile:true});
  requireValue(info.size<=maximum,'PRIVATE_ARTIFACT_TOO_LARGE');
  return fs.readFileSync(filename);
}
function writePrivate(filename,data) {
  const descriptor=fs.openSync(filename,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);
  try {fs.writeFileSync(descriptor,data);fs.fsyncSync(descriptor);} finally {fs.closeSync(descriptor);}
}
function replacePrivate(filename,data,expectedHash) {
  requireValue(sha(bytes(filename))===expectedHash,'PRIVATE_CONFIG_CHANGED');
  const temporary=filename+'.ad-'+randomUUID()+'.tmp';
  writePrivate(temporary,data);
  try {fs.renameSync(temporary,filename);} finally {try{fs.unlinkSync(temporary);}catch{}}
}
export function validateAdTestEvidence(ci,{expectedCommit,runId}) {
  requireValue(ci?.schema===1 && ci.phase==='verified' && !ci.pipelineFailureCode &&
    ci.commit===expectedCommit && ci.runId===runId && ci.testExitCode===0 &&
    ci.testSummary?.fail===0 && ci.testSummary?.pass>0 &&
    AD_REQUIRED_TESTS.every(name=>ci.testFiles?.includes(name)), 'VERIFIED_AD_CI_REQUIRED');
  return true;
}
function readCi(commit,runId) {
  const filename=path.join(g.runtime,'ar-ci-'+runId+'-'+commit.slice(0,12)+'.json');
  const raw=bytes(filename),ci=JSON.parse(raw);
  validateAdTestEvidence(ci,{expectedCommit:commit,runId});
  return {ci,raw,path:filename,sha256:sha(raw)};
}
// The writer is injected only by trusted isolated fixtures. A failed exclusive
// creation returns no owner; its caller therefore cannot overwrite old evidence.
export function createAdAttemptReceipt(filename,record,{writer=g.writeRecord}={}) {
  writer(filename,record,true);
  return Object.freeze({update:next=>writer(filename,next)});
}

export function buildAdTransition(configuration,environment,{runtime=g.runtime}={}) {
  requireValue(configuration && typeof configuration==='object' && !Array.isArray(configuration) &&
    typeof environment==='string','GOOGLE_SOURCE_REQUIRED');
  const before=structuredClone(configuration),domain=before.domains?.console;
  requireValue(domain && !domain.auth && !domain.abitad &&
    domain.authStrategies?.oidc?.custom?.preset==='google' &&
    !Object.keys(before.settings||{}).some(key=>/^abitad/i.test(key)) &&
    !/^\s*ABIT_(?:AD|ENTRA)_/m.test(environment),'GOOGLE_SOURCE_REQUIRED');
  const next=structuredClone(before);
  Object.assign(next.domains.console,{
    auth:'abit-ad',abitad:adNativeConfiguration(AD_RELEASE_POLICY),
    ldapUserKey:'abitImmutableId',ldapUserName:'samAccountName',
    ldapUserEmail:'userPrincipalName',ldapUserRealName:'displayName',
    abitad_google_migration:true,
  });
  next.settings.abitAdLoginAttemptDatabase=path.join(runtime,'gateway','auth.sqlite');
  const adEnv={
    ABIT_AD_ENABLED:'1',ABIT_AD_REALM:AD_RELEASE_POLICY.realm,ABIT_AD_UPN_SUFFIX:AD_RELEASE_POLICY.upnSuffix,
    ABIT_AD_DC_HOSTNAME:AD_RELEASE_POLICY.dcHostname,ABIT_AD_SEARCH_BASE:AD_RELEASE_POLICY.searchBase,
    ABIT_AD_DOMAIN_SID:AD_RELEASE_POLICY.domainSid,ABIT_AD_NETBIOS_DOMAIN:AD_RELEASE_POLICY.netbiosDomain,
    ABIT_AD_REQUIRED_GROUP_SIDS:AD_RELEASE_POLICY.requiredGroupSids.join(','),ABIT_AD_GOOGLE_MIGRATION:'1',
  };
  const nextEnvironment=environment+(environment.endsWith('\n')?'':'\n')+
    '# Reviewed company AD sign-in; existing Google identities retained for migration.\n'+
    Object.entries(adEnv).map(([key,value])=>key+'='+JSON.stringify(value)).join('\n')+'\n';
  const stripped=structuredClone(next);
  for(const name of ['auth','abitad','ldapUserKey','ldapUserName','ldapUserEmail','ldapUserRealName','abitad_google_migration'])delete stripped.domains.console[name];
  delete stripped.settings.abitAdLoginAttemptDatabase;
  requireValue(equal(stripped,before),'NON_AUTH_CONFIGURATION_CHANGE');
  return {configuration:next,environment:nextEnvironment,
    configurationBytes:Buffer.from(JSON.stringify(next,null,2)+'\n'),environmentBytes:Buffer.from(nextEnvironment)};
}

export const AD_IDENTITY_AUTHORIZATION_FIELDS = Object.freeze([
  '_id','type','domain','meshid','links','siteadmin','realms','groups','consent','flags','creatorid','deleted',
]);
function canonicalIdentityValue(value) {
  if(Array.isArray(value))return value.map(canonicalIdentityValue);
  if(value && typeof value==='object')return Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonicalIdentityValue(value[key])]));
  return value;
}
export function summarizeAdIdentityState(raw) {
  requireValue(typeof raw==='string' && Buffer.byteLength(raw)<=128*1024*1024,'IDENTITY_SNAPSHOT_INVALID');
  const records=new Map(),types=['node','mesh','user','ugrp'];
  for(const line of raw.split(/\r?\n/)){
    if(!line.trim())continue;
    const item=JSON.parse(line);
    if(item && typeof item._id==='string' && types.some(type=>item._id.startsWith(type+'/'))){
      requireValue(item._id.length<=2048,'IDENTITY_SNAPSHOT_INVALID');
      if(item.$$deleted)records.delete(item._id);
      else records.set(item._id,Object.fromEntries(AD_IDENTITY_AUTHORIZATION_FIELDS.filter(key=>Object.hasOwn(item,key)).map(key=>[key,item[key]])));
    }
  }
  return Object.fromEntries(types.map(type=>{
    const ids=[...records.keys()].filter(id=>id.startsWith(type+'/')).sort();
    const authorization=ids.map(id=>canonicalIdentityValue(records.get(id)));
    return [type,{count:ids.length,idsSHA256:sha(JSON.stringify(ids)),authorizationSHA256:sha(JSON.stringify(authorization))}];
  }));
}
function identities() {
  return summarizeAdIdentityState(bytes(path.join(g.runtime,'meshcentral.db'),128*1024*1024).toString('utf8'));
}
export const AD_RECOVERY_IDENTITY = 'user/console/imran';
const RECOVERY_CREDENTIAL_FIELDS = Object.freeze([
  'hash','salt','passtype','passtag','passchange','otpsecret','otphkeys','otpduo','otpkeys','otpdev',
  'phone','msghandle','email','emailVerified',
]);
const lowerKeys=value=>Object.fromEntries(Object.entries(value||{}).map(([key,item])=>[key.toLowerCase(),item]));
// This is a private deployment snapshot, never an authentication proof. Native
// password verification and mandatory MFA/enrollment keep their original flow.
export function reviewAdRecoveryIdentity(raw,configuration,{requireEligible=true}={}) {
  requireValue(typeof raw==='string' && Buffer.byteLength(raw)<=128*1024*1024,'RECOVERY_SNAPSHOT_INVALID');
  let user;
  for(const line of raw.split(/\r?\n/)){
    if(!line.trim())continue;
    const item=JSON.parse(line);
    if(item?._id===AD_RECOVERY_IDENTITY)user=item.$$deleted?undefined:item;
  }
  const settings=lowerKeys(configuration?.settings),domain=lowerKeys(configuration?.domains?.console);
  const requirements=lowerKeys(domain.passwordrequirements);
  const present=!!user,rights=user?.siteadmin??0;
  const rightsValid=Number.isInteger(rights) && rights>=0 && rights<=0xffffffff;
  const disabled=!present || user.deleted===true || user.disabled===true ||
    !rightsValid || (rights!==0xffffffff && (rights&32)!==0);
  const settingsLocked=!rightsValid || (rights!==0xffffffff && (rights&1024)!==0);
  const localCredentialPresent=typeof user?.hash==='string' && user.hash.length>0 && user.hash.length<=8192 &&
    typeof user?.salt==='string' && user.salt.length>0 && user.salt.length<=8192 && !user._CRYPT;
  const mandatoryMfaPolicy=settings.no2factorauth!==true && requirements.force2factor===true;
  const mfaEnrollment={
    totp:typeof user?.otpsecret==='string' && user.otpsecret.length>0,
    hardwareKeys:Array.isArray(user?.otphkeys)?user.otphkeys.length:0,
    duo:user?.otpduo!=null,
    push:user?.otpdev!=null,
    email:user?.otpekey!=null,
    sms:user?.phone!=null,
    messaging:user?.msghandle!=null,
  };
  // Email/SMS/message challenge codes and timestamps are intentionally excluded.
  // Their registration presence is bound separately from stable secret material.
  // Hardware counters and consumed backup-code flags are authentication activity.
  const credential=present?Object.fromEntries(RECOVERY_CREDENTIAL_FIELDS.filter(key=>Object.hasOwn(user,key)).map(key=>[key,user[key]])):null;
  if(Array.isArray(credential?.otphkeys))credential.otphkeys=credential.otphkeys.map(key=>
    key && typeof key==='object'?Object.fromEntries(Object.entries(key).filter(([name])=>name!=='counter')):key);
  if(credential?.otpkeys && Array.isArray(credential.otpkeys.keys))credential.otpkeys={
    ...credential.otpkeys,keys:credential.otpkeys.keys.map(key=>
      key && typeof key==='object'?Object.fromEntries(Object.entries(key).filter(([name])=>name!=='u')):key)};
  const material=present?{credential,enrollment:mfaEnrollment}:null;
  const recoveryEligible=present && user.type==='user' && user.domain==='console' &&
    localCredentialPresent && !disabled && !settingsLocked && mandatoryMfaPolicy;
  const result={
    schema:1,userId:AD_RECOVERY_IDENTITY,present,localCredentialPresent,disabled,settingsLocked,
    mandatoryMfaPolicy,recoveryEligible,mfaEnrollment,
    mfaEnrollmentRecorded:mfaEnrollment.totp || mfaEnrollment.hardwareKeys>0 ||
      mfaEnrollment.duo || mfaEnrollment.push || mfaEnrollment.email || mfaEnrollment.sms || mfaEnrollment.messaging,
    stableCredentialMfaSHA256:sha(JSON.stringify(canonicalIdentityValue(material))),
    realUserRecoverySignInVerified:false,
  };
  if(requireEligible)requireValue(recoveryEligible,'EXISTING_RECOVERY_IDENTITY_NOT_ELIGIBLE');
  return result;
}
function recoveryIdentity(options) {
  return reviewAdRecoveryIdentity(
    bytes(path.join(g.runtime,'meshcentral.db'),128*1024*1024).toString('utf8'),
    JSON.parse(bytes(path.join(g.runtime,'config.json'))),options);
}

function meshDefinition() {
  const unit=g.systemctl(['cat',MESH]).stdout;
  const effective=g.systemctl(['show',MESH,'--property=WorkingDirectory,Environment,EnvironmentFiles,FragmentPath,DropInPaths,Type,User,Group,NeedDaemonReload']).stdout;
  requireValue(effective.includes('WorkingDirectory='+g.repository+'\n')&&effective.includes('NeedDaemonReload=no\n'),'MESH_UNIT_MISMATCH');
  return sha(JSON.stringify({unit,effective}));
}
function frozenState() {
  return {protectedHashes:g.protectedHashes(),nativeHashes:g.nativeHashes(),identities:identities(),
    gatewayUnitSHA256:g.serviceDefinition(),meshUnitSHA256:meshDefinition(),
    managerEnvironmentSHA256:g.managerProviderHash()};
}
function unaffected(before,after) {
  return equal(Object.keys(before.protectedHashes),Object.keys(after.protectedHashes)) &&
    equal(Object.keys(before.nativeHashes),Object.keys(after.nativeHashes)) &&
    Object.keys(before.protectedHashes).every(name=>MUTABLE_PROTECTED.has(name)||before.protectedHashes[name]===after.protectedHashes[name]) &&
    Object.keys(before.nativeHashes).every(name=>[WEB,USER].includes(name)||before.nativeHashes[name]===after.nativeHashes[name]) &&
    before.gatewayUnitSHA256===after.gatewayUnitSHA256 && before.meshUnitSHA256===after.meshUnitSHA256 &&
    before.managerEnvironmentSHA256===after.managerEnvironmentSHA256;
}
function administratorCommand(commit,runId,ciHash,installerHash,action) {
  requireValue(['install','upgrade','current'].includes(action),'REVIEWED_HELPER_ACTION_REQUIRED');
  if(action==='current')return '# Exact protected artifact pins match; this does not prove a privileged operation completed.\n'+
    '# Do not repeat installation. Before authorizing activation, the operator must observe a completed root installed_verified or upgraded_verified receipt and independently reconcile files, sockets, directory readiness and live application state.\n';
  const filename=path.join(g.repository,'scripts/abit-ad-install.py');
  const code=[
    'import os,stat,hashlib,sys',
    'p='+JSON.stringify(filename),
    'd=os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)',
    'for c in p.split("/")[1:-1]:',
    ' n=os.open(c,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=d);os.close(d);d=n',
    'f=os.open(p.split("/")[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=d);os.close(d)',
    's=os.fstat(f)',
    'assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<=131072',
    'with os.fdopen(f,"rb") as r:b=r.read(131073)',
    'assert len(b)==s.st_size and hashlib.sha256(b).hexdigest()=='+JSON.stringify(installerHash),
    'sys.argv=[p,*sys.argv[1:]]',
    'exec(compile(b,p,"exec"),{"__name__":"__main__","__file__":p})',
  ].join('\n');
  return '# Review this exact one-time administrator '+action+' before execution.\n'+
    '# Run in an authorized root session. No sudo policy or audit exception is created.\n'+
    '/usr/bin/python3 -I -B -c '+quoted(code)+' '+action+' --expected-commit '+commit+
    ' --ci-run-id '+runId+' --ci-evidence-sha256 '+ciHash+' --script-sha256 '+installerHash+
    ' --approval-reference '+quoted('REPLACE_WITH_PRODUCTION_SECURITY_APPROVAL_REFERENCE')+'\n';
}

export async function prepareAdRelease({expectedCommit,runId}) {
  g.assertSource(expectedCommit);
  const evidence=readCi(expectedCommit,runId),baseline=captureCIBaseline(expectedCommit);
  requireValue(equal(baseline,evidence.ci.baseline),'STATE_CHANGED_AFTER_CI');
  const paths=names(runId,expectedCommit);
  requireValue(Object.values(paths).every(filename=>!fs.existsSync(filename)),'REVIEW_ARTIFACT_ALREADY_EXISTS');
  const beforeConfig=bytes(path.join(g.runtime,'config.json')),beforeEnv=bytes(path.join(g.runtime,'gateway.env'));
  const change=buildAdTransition(JSON.parse(beforeConfig),beforeEnv.toString('utf8'));
  const checked=validateMeshConfiguration(change.configuration,g.runtime);
  requireValue(checked.adAuth===true && checked.adGoogleMigration===true && checked.googleOidc===true &&
    checked.entraOidc!==true && equal(checked.ad,AD_RELEASE_POLICY),'AD_PROFILE_MISMATCH');
  const web=fs.readFileSync(path.join(g.repository,WEB)),user=fs.readFileSync(path.join(g.repository,USER));
  const expectedWeb=sha(patchMeshAdSource(web)),expectedUser=sha(patchMeshAdUserSource(user));
  const before=frozenState(),recoveryIdentityBefore=recoveryIdentity(),services=g.servicesState();g.assertActive(services);
  const installer=path.join(g.repository,'scripts/abit-ad-install.py'),installerHash=g.hashFile(installer),installation=helperInstallation();
  const plan={schema:1,phase:'prepared',sourceCommit:expectedCommit,runId,createdAt:new Date().toISOString(),
    ciEvidence:{path:evidence.path,sha256:evidence.sha256,testSummary:evidence.ci.testSummary},
    policy:AD_RELEASE_POLICY,before,recoveryIdentityBefore,servicesBefore:services,paths,identityAuthorizationFields:AD_IDENTITY_AUTHORIZATION_FIELDS,
    expected:{configSHA256:sha(change.configurationBytes),envSHA256:sha(change.environmentBytes),
      nativeWebSHA256:expectedWeb,nativeUserSHA256:expectedUser},
    protectedHelper:{helper:AD_VERIFIER.helper,sha256:AD_VERIFIER.sha256,files:AD_VERIFIER_FILES},
    installerSHA256:installerHash,helperInstallation:installation,
    supervisedRootOutcomeReconciliationRequired:true,rootOutcomeVerifiedByPreparation:false,
    mutations:['Prepare only the durable AD attempt table in the existing auth.sqlite; retain all other rows and keys.',
      'Patch only the reviewed native webserver.js and meshuser.js bytes.',
      'Preserve only existing imran management recovery with original password proof, mandatory MFA/enrollment, unchanged rights and no plugin authority.',
      'Replace only the explicit AD fields in config.json and append the approved ABIT_AD_ metadata to gateway.env.',
      'Stop/start only Mesh and gateway once; retain tunnel/agent processes and existing device IDs.'],
    pending:['Production/security approval reference supplied at activation',installation.action==='current'?'Current helper pins alone do not prove a completed privileged operation':'Exact administrator helper '+installation.action,
      'Observe a completed root installed_verified/upgraded_verified receipt and independently reconcile files, sockets, directory readiness and live application state before authorizing an activation queue.',
      'Private user AD sign-in acceptance',
      'Existing imran recovery MFA enrollment, if needed, and fresh password-plus-MFA sign-in acceptance'],
    rollback:'Restore the exact private config/env and reviewed Google native pins; retain auth/jobs databases, budgets, grants, keys and identities. Root helper removal is a separately approved post-rollback action.',
    realADPasswordSignInVerified:false,realUserRecoverySignInVerified:false};
  writePrivate(paths.configBefore,beforeConfig);writePrivate(paths.envBefore,beforeEnv);
  writePrivate(paths.configAfter,change.configurationBytes);writePrivate(paths.envAfter,change.environmentBytes);
  writePrivate(paths.administrator,administratorCommand(expectedCommit,runId,evidence.sha256,installerHash,installation.action));
  writePrivate(paths.plan,JSON.stringify(plan,null,2)+'\n');
  return {phase:'prepared',planPath:paths.plan,planSha256:sha(bytes(paths.plan)),administratorCommandPath:paths.administrator};
}

function reviewedPlan(expectedCommit,expectedHash) {
  requireValue(/^[a-f0-9]{64}$/.test(expectedHash||''),'REVIEWED_PLAN_HASH_REQUIRED');
  const candidates=fs.readdirSync(g.runtime).filter(name=>new RegExp('^ar-ad-[0-9]{1,16}-'+expectedCommit.slice(0,12)+'\\.plan\\.json$').test(name));
  requireValue(candidates.length<=100,'PLAN_RECONCILIATION_REQUIRED');
  const matches=candidates.map(name=>path.join(g.runtime,name)).filter(filename=>sha(bytes(filename))===expectedHash);
  requireValue(matches.length===1,'EXACT_REVIEWED_PLAN_REQUIRED');
  const plan=JSON.parse(bytes(matches[0]));
  requireValue(plan.schema===1 && plan.phase==='prepared' && plan.sourceCommit===expectedCommit &&
    canonicalRun(plan.runId) && equal(plan.paths,names(plan.runId,expectedCommit)) &&
    equal(plan.policy,AD_RELEASE_POLICY) && equal(plan.identityAuthorizationFields,AD_IDENTITY_AUTHORIZATION_FIELDS) &&
    plan.recoveryIdentityBefore?.schema===1 && plan.recoveryIdentityBefore.userId===AD_RECOVERY_IDENTITY &&
    plan.recoveryIdentityBefore.recoveryEligible===true && plan.recoveryIdentityBefore.realUserRecoverySignInVerified===false,'REVIEWED_PLAN_INVALID');
  requireValue(plan.supervisedRootOutcomeReconciliationRequired===true && plan.rootOutcomeVerifiedByPreparation===false &&
    ['install','upgrade','current'].includes(plan.helperInstallation?.action) &&
    (plan.helperInstallation.action!=='upgrade'||equal(plan.helperInstallation.previous,AD_HELPER_PREVIOUS)),'REVIEWED_HELPER_ACTION_REQUIRED');
  const prior=readCi(expectedCommit,plan.runId);
  requireValue(prior.sha256===plan.ciEvidence.sha256,'REVIEWED_CI_EVIDENCE_CHANGED');
  for(const [key,expected] of [['configBefore',plan.before.protectedHashes['config.json']],['envBefore',plan.before.protectedHashes['gateway.env']],
    ['configAfter',plan.expected.configSHA256],['envAfter',plan.expected.envSHA256]])requireValue(sha(bytes(plan.paths[key]))===expected,'REVIEWED_CONFIG_ARTIFACT_CHANGED');
  requireValue(plan.protectedHelper.sha256===AD_VERIFIER.sha256 && equal(plan.protectedHelper.files,AD_VERIFIER_FILES) &&
    g.hashFile(path.join(g.repository,'scripts/abit-ad-install.py'))===plan.installerSHA256,'REVIEWED_HELPER_MANIFEST_CHANGED');
  return plan;
}
function lockActivation() {
  const filename=path.join(g.runtime,'ar-branding-activation.lock'),nonce=randomUUID();
  writePrivate(filename,JSON.stringify({nonce,pid:process.pid,operation:'ad-transition'}));
  return ()=>{try{const value=JSON.parse(bytes(filename));if(value.nonce===nonce)fs.unlinkSync(filename);}catch{}};
}
function expectedProtected(plan,state,provider) {
  return unaffected(plan.before,state) &&
    state.protectedHashes['config.json']===(provider==='ad'?plan.expected.configSHA256:plan.before.protectedHashes['config.json']) &&
    state.protectedHashes['gateway.env']===(provider==='ad'?plan.expected.envSHA256:plan.before.protectedHashes['gateway.env']) &&
    state.nativeHashes[WEB]===(provider==='ad'?plan.expected.nativeWebSHA256:plan.before.nativeHashes[WEB]) &&
    state.nativeHashes[USER]===(provider==='ad'?plan.expected.nativeUserSHA256:plan.before.nativeHashes[USER]);
}
async function publicProvider(provider,logoHash) {
  const health=await g.health(),login=await g.fetchPublic('/login'),logo=await g.fetchPublic('/assets/ar-logo.png',8*1024*1024);
  const html=login.bytes.toString('utf8');
  requireValue(login.status===200 && /<img\b[^>]*\bsrc=["']\/assets\/ar-logo\.png["']/i.test(html),'PUBLIC_BRANDING_NOT_VERIFIED');
  requireValue(logo.status===200 && /^image\/png/.test(logo.type) && sha(logo.bytes)===logoHash,'PUBLIC_LOGO_NOT_VERIFIED');
  requireValue(/action=["']\/login\/google["']/.test(html),'MIGRATION_GOOGLE_FORM_MISSING');
  const company=html.includes('>Company account<') && html.includes('placeholder="jam.kamran@abitcons.com"') && html.includes('Windows account password');
  requireValue(provider==='ad'?company:!company,'PUBLIC_PROVIDER_MISMATCH');
  return health;
}
async function startAndVerify(before,provider,logoHash) {
  for(const unit of [MESH,GATEWAY])g.systemctl(['start',unit],{timeout:30000});
  let after,health;
  for(let attempt=0;attempt<15;attempt++){
    try {after=g.servicesState();g.assertActive(after);health=await publicProvider(provider,logoHash);break;}
    catch(error){if(attempt===14)throw error;await delay(1000);}
  }
  requireValue(after[MESH].MainPID!==before[MESH].MainPID && after[GATEWAY].MainPID!==before[GATEWAY].MainPID,'RESTART_PID_NOT_CHANGED');
  for(const unit of Object.keys(before).filter(name=>![MESH,GATEWAY].includes(name)))requireValue(equal(before[unit],after[unit]),'UNRELATED_SERVICE_CHANGED');
  return {servicesAfter:after,health};
}
async function directoryReadiness() {
  await verifyAdRuntime();
  const resolve=createAdPrincipalResolver();
  for(const userPrincipalName of ['jam.kamran@abitcons.com','jamal.nasir@abitcons.com']){
    const principal=await resolve({userPrincipalName,configuration:AD_RELEASE_POLICY});
    const status=await checkAdAccountStatus({sid:principal.sid,configuration:AD_RELEASE_POLICY});
    requireValue(status.allowed===true,'EXPECTED_DIRECTORY_ACCOUNT_NOT_READY');
  }
  return {checkedAccounts:2,onlineDirectoryStatusVerified:true,passwordSignInVerified:false};
}
function recordPath(action,runId,commit) {
  requireValue(canonicalRun(runId)&&canonicalCommit(commit),'RELEASE_ID_REQUIRED');
  return path.join(g.runtime,'ar-ad-'+action+'-'+runId+'-'+commit.slice(0,12)+'.json');
}

export async function activateAdRelease({expectedCommit,runId,approvalReference,reviewedPlanSha256}) {
  g.assertSource(expectedCommit);
  requireValue(approval(approvalReference),'PRODUCTION_SECURITY_APPROVAL_REQUIRED');
  const fresh=readCi(expectedCommit,runId),plan=reviewedPlan(expectedCommit,reviewedPlanSha256);
  requireValue(plan.runId!==runId,'PRIOR_REVIEWED_PLAN_REQUIRED');
  requireValue(equal(captureCIBaseline(expectedCommit),fresh.ci.baseline) && equal(frozenState(),plan.before) &&
    equal(recoveryIdentity(),plan.recoveryIdentityBefore),'REVIEWED_STATE_CHANGED');
  const release=lockActivation(),receipt=recordPath('activation',runId,expectedCommit);
  let attempt;
  const ciSnapshotPath=recordPath('tested-ci',runId,expectedCommit);
  let record={schema:1,phase:'preflight',sourceCommit:expectedCommit,runId,planRunId:plan.runId,planSha256:reviewedPlanSha256,
    approvalReference,ciEvidence:{path:ciSnapshotPath,originalPath:fresh.path,sha256:fresh.sha256},startedAt:new Date().toISOString(),mutationAttempted:false,
    realADPasswordSignInVerified:false,realUserRecoverySignInVerified:false,originalCommandsReplayed:false};
  try {
    attempt=createAdAttemptReceipt(receipt,record);
    writePrivate(ciSnapshotPath,fresh.raw);
    const before=g.servicesState();g.assertActive(before);g.assertNoUnfinishedJobs();
    const readiness=await directoryReadiness();
    requireValue(equal(frozenState(),plan.before) && equal(recoveryIdentity(),plan.recoveryIdentityBefore),'REVIEWED_STATE_CHANGED');
    g.assertNoUnfinishedJobs();
    record={...record,servicesBefore:before,readiness,phase:'preparing_budget',mutationAttempted:true};attempt.update(record);
    // Explicit order avoids a gateway/Mesh startup cycle. Only the new budget
    // table/version are prepared; no live auth/session/job object is constructed.
    const db=new DatabaseSync(path.join(g.runtime,'gateway/auth.sqlite'));
    try{prepareAdLoginBudget(db);}finally{db.close();}
    assertAdLoginBudget(path.join(g.runtime,'gateway/auth.sqlite'));
    requireValue(equal(frozenState(),plan.before) && equal(recoveryIdentity(),plan.recoveryIdentityBefore),'STATE_CHANGED_DURING_BUDGET_PREPARATION');
    g.assertNoUnfinishedJobs();
    record.phase='stopping_application_services';attempt.update(record);
    for(const unit of [GATEWAY,MESH])g.systemctl(['stop',unit],{timeout:30000});
    record.phase='applying_ad_configuration';attempt.update(record);
    await applyAdPatch({meshRoot:path.join(g.repository,'node_modules/meshcentral')});
    replacePrivate(path.join(g.runtime,'config.json'),bytes(plan.paths.configAfter),plan.before.protectedHashes['config.json']);
    replacePrivate(path.join(g.runtime,'gateway.env'),bytes(plan.paths.envAfter),plan.before.protectedHashes['gateway.env']);
    await preflightMesh({configPath:path.join(g.runtime,'config.json')});
    const afterConfiguration=frozenState();
    requireValue(expectedProtected(plan,afterConfiguration,'ad') && equal(afterConfiguration.identities,plan.before.identities) &&
      equal(recoveryIdentity(),plan.recoveryIdentityBefore),'AD_STATE_NOT_VERIFIED');
    record.phase='starting_application_services';attempt.update(record);
    const result=await startAndVerify(before,'ad',fresh.ci.baseline.logoSHA256);
    const after=frozenState();
    requireValue(expectedProtected(plan,after,'ad') && equal(after.identities,plan.before.identities) &&
      equal(recoveryIdentity(),plan.recoveryIdentityBefore),'AD_POSTCONDITIONS_FAILED');
    g.assertSource(expectedCommit);
    record={...record,...result,phase:'activated',provider:'ad-with-existing-google-migration',
      protectedIdentityFilesUnchanged:true,configurationChangeVerified:true,identityKeysUnchanged:true,identityAuthorizationUnchanged:true,
      recoveryStableCredentialsUnchanged:true,verifiedAt:new Date().toISOString()};
    attempt.update(record);
    return {phase:'activated',receiptPath:receipt,provider:record.provider,health:result.health,
      realADPasswordSignInVerified:false,realUserRecoverySignInVerified:false};
  } catch(error) {
    record.phase=record.mutationAttempted?'activation_outcome_unverified':'preflight_failed';
    record.failureCode=errorCode(error);record.requiresReconciliation=record.mutationAttempted;
    if(attempt){try{record.servicesObserved=g.servicesState();attempt.update(record);}catch{}}
    throw error;
  } finally {release();}
}

export function validateAdRollbackState(plan,state) {
  requireValue(unaffected(plan.before,state),'PROTECTED_ROLLBACK_STATE_CHANGED');
  for(const [name,allowed] of [['config.json',[plan.before.protectedHashes['config.json'],plan.expected.configSHA256]],
    ['gateway.env',[plan.before.protectedHashes['gateway.env'],plan.expected.envSHA256]]])
    requireValue(allowed.includes(state.protectedHashes[name]),'UNKNOWN_CONFIGURATION_ROLLBACK_BLOCKED');
  for(const [name,allowed] of [[WEB,[plan.before.nativeHashes[WEB],plan.expected.nativeWebSHA256]],
    [USER,[plan.before.nativeHashes[USER],plan.expected.nativeUserSHA256]]])
    requireValue(allowed.includes(state.nativeHashes[name]),'UNKNOWN_NATIVE_ROLLBACK_BLOCKED');
  return true;
}
export function validateAdActivationEvidence(original,snapshot,{expectedCommit,activationRunId,reviewedPlanSha256,snapshotSha256}) {
  validateAdTestEvidence(snapshot,{expectedCommit,runId:activationRunId});
  requireValue(original?.sourceCommit===expectedCommit && original.runId===activationRunId &&
    original.planSha256===reviewedPlanSha256 && canonicalRun(original.planRunId) && original.planRunId!==activationRunId &&
    original.mutationAttempted===true &&
    original.ciEvidence?.sha256===snapshotSha256,'ORIGINAL_ACTIVATION_EVIDENCE_REQUIRED');
  return true;
}

export async function rollbackAdRelease({expectedCommit,runId,activationRunId,approvalReference,reviewedPlanSha256}) {
  g.assertSource(expectedCommit);
  requireValue(approval(approvalReference)&&canonicalRun(activationRunId),'REVIEWED_ROLLBACK_APPROVAL_REQUIRED');
  const plan=reviewedPlan(expectedCommit,reviewedPlanSha256);
  const originalPath=recordPath('activation',activationRunId,expectedCommit),original=JSON.parse(bytes(originalPath));
  const snapshotPath=recordPath('tested-ci',activationRunId,expectedCommit),snapshotBytes=bytes(snapshotPath),snapshot=JSON.parse(snapshotBytes);
  requireValue(original.ciEvidence?.path===snapshotPath && original.planRunId===plan.runId,'ORIGINAL_ACTIVATION_EVIDENCE_REQUIRED');
  validateAdActivationEvidence(original,snapshot,{expectedCommit,activationRunId,reviewedPlanSha256,snapshotSha256:sha(snapshotBytes)});
  const initial=frozenState(),recoveryBefore=recoveryIdentity({requireEligible:false});
  validateAdRollbackState(plan,initial);
  const release=lockActivation(),receipt=recordPath('rollback',runId,expectedCommit);
  let attempt;
  let record={schema:1,phase:'preflight',sourceCommit:expectedCommit,runId,originalActivationRunId:activationRunId,
    originalActivationReceiptSHA256:sha(bytes(originalPath)),planSha256:reviewedPlanSha256,approvalReference,
    mutationAttempted:false,originalCommandsReplayed:false,authDatabaseRestored:false,loginBudgetReset:false,
    realUserRecoverySignInVerified:false};
  try {
    attempt=createAdAttemptReceipt(receipt,record);
    g.assertNoUnfinishedJobs();const before=g.servicesState();
    for(const unit of Object.keys(before).filter(name=>![GATEWAY,MESH].includes(name)))
      requireValue(before[unit].ActiveState==='active'&&before[unit].SubState==='running','UNRELATED_SERVICE_NOT_ACTIVE');
    requireValue(equal(frozenState(),initial) && equal(recoveryIdentity({requireEligible:false}),recoveryBefore),'ROLLBACK_STATE_CHANGED');
    record={...record,phase:'stopping_application_services',servicesBefore:before,mutationAttempted:true};attempt.update(record);
    for(const unit of [GATEWAY,MESH])g.systemctl(['stop',unit],{timeout:30000});
    await applyAdPatch({meshRoot:path.join(g.repository,'node_modules/meshcentral'),restoreGoogle:true});
    replacePrivate(path.join(g.runtime,'config.json'),bytes(plan.paths.configBefore),initial.protectedHashes['config.json']);
    replacePrivate(path.join(g.runtime,'gateway.env'),bytes(plan.paths.envBefore),initial.protectedHashes['gateway.env']);
    await preflightMesh({configPath:path.join(g.runtime,'config.json')});
    requireValue(expectedProtected(plan,frozenState(),'google'),'GOOGLE_RESTORE_NOT_VERIFIED');
    const result=await startAndVerify(before,'google',readCi(expectedCommit,plan.runId).ci.baseline.logoSHA256);
    const after=frozenState();
    requireValue(expectedProtected(plan,after,'google')&&equal(after.identities,initial.identities)&&
      equal(recoveryIdentity({requireEligible:false}),recoveryBefore),'ROLLBACK_POSTCONDITIONS_FAILED');
    g.assertSource(expectedCommit);
    record={...record,...result,phase:'rolled_back',provider:'google',protectedFilesUnchanged:true,
      identityKeysUnchanged:true,identityAuthorizationUnchanged:true,recoveryStableCredentialsUnchanged:true,
      verifiedAt:new Date().toISOString(),protectedRootHelperRetained:true};
    attempt.update(record);
    return {phase:'rolled_back',receiptPath:receipt,provider:'google',health:result.health,protectedRootHelperRetained:true};
  }catch(error){
    record.phase=record.mutationAttempted?'rollback_outcome_unverified':'preflight_failed';
    record.failureCode=errorCode(error);record.requiresReconciliation=record.mutationAttempted;
    if(attempt){try{record.servicesObserved=g.servicesState();attempt.update(record);}catch{}}
    throw error;
  }finally{release();}
}

export function parseAdReleaseArguments(argv) {
  const action=argv[0],values={};
  requireValue(['--prepare','--activate','--rollback'].includes(action),'AD_RELEASE_ACTION_REQUIRED');
  const namesMap={'--expected-commit':'expectedCommit','--run-id':'runId','--approval-reference':'approvalReference',
    '--reviewed-plan-sha256':'reviewedPlanSha256','--activation-run-id':'activationRunId'};
  for(let index=1;index<argv.length;index+=2){
    const name=namesMap[argv[index]],value=argv[index+1];
    requireValue(name&&typeof value==='string'&&!Object.hasOwn(values,name),'AD_RELEASE_ARGUMENT_INVALID');values[name]=value;
  }
  requireValue(canonicalCommit(values.expectedCommit)&&canonicalRun(values.runId),'RELEASE_ID_REQUIRED');
  if(action==='--prepare')requireValue(Object.keys(values).length===2,'PREPARE_ARGUMENT_INVALID');
  else requireValue(approval(values.approvalReference)&&/^[a-f0-9]{64}$/.test(values.reviewedPlanSha256||''),'PRODUCTION_SECURITY_APPROVAL_REQUIRED');
  if(action==='--rollback')requireValue(canonicalRun(values.activationRunId),'ORIGINAL_ACTIVATION_REQUIRED');
  if(action==='--activate')requireValue(values.activationRunId===undefined,'ACTIVATION_ARGUMENT_INVALID');
  return {action,values};
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  (async()=>{const {action,values}=parseAdReleaseArguments(process.argv.slice(2));
    const result=await (action==='--prepare'?prepareAdRelease(values):action==='--activate'?activateAdRelease(values):rollbackAdRelease(values));
    process.stdout.write(JSON.stringify(result)+'\n');
  })().catch(error=>{process.stderr.write(JSON.stringify({phase:'not_verified',code:errorCode(error),
    note:'Inspect private evidence. No automatic restart, rollback, database restore or command replay was attempted.'})+'\n');process.exitCode=1;});
}
