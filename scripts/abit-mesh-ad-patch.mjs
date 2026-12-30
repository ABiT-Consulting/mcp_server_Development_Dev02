/**
 * Reviewed direct Windows AD adapter for pinned MeshCentral 1.3.2.
 * This patch composes the reviewed Google hardening for a controlled migration.
 * It does not configure providers, change accounts or start services.
 */
import { createHash, randomBytes } from 'node:crypto';
import { lstat, open, readFile, rename, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Script } from 'node:vm';
import { MESH_OIDC_PATCH, patchMeshOidcSource } from './abit-mesh-oidc-patch.mjs';
import { adUserFromResult } from '../src/abit-ad-profile.mjs';
const require = createRequire(import.meta.url);
export const MESH_AD_PATCH = Object.freeze({
  patchId:'abit-meshcentral-1.3.2-ad-erp-pairing-2', meshVersion:'1.3.2',
  baseSha256:MESH_OIDC_PATCH.patchedSha256,
  priorSha256:'ecbc07457f74820d39e12b32e003ae47de81b3635c9c8523be9de04220a7d476',
  patchedSha256:'0a733f169f1d037117813fd8fd8058ed50b2be56faea8349a3511339196c8ecd',
  userOriginalSha256:'a11b1ec5ffa5253767e6a143ae9068cb8e29ba27d574d57c7e7444f3abc58d21',
  userPatchedSha256:'ea104ccb3caa1333f40de40974ff2c75d91da80eeca004c7795cee7f54ab906a'
});
export class MeshAdPatchError extends Error {
  constructor(code, message, actualSha256) { super(message); this.name='MeshAdPatchError'; this.code=code; if(actualSha256) this.actualSha256=actualSha256; }
}
const fail=(code,message,actual)=>{throw new MeshAdPatchError(code,message,actual);};
const sha256=value=>createHash('sha256').update(value).digest('hex');
const lines=value=>value.replace(/\r?\n/g,'\r\n');
export function isAbitAdLocalRecoveryIdentity(domain, user) {
  return domain?.id === 'console' && domain.auth === 'abit-ad' && domain.abitad_google_migration === true &&
    user?._id === 'user/console/imran' && user.domain === 'console';
}
export function canAbitAdLocalRecoveryLogin(name, domain, user, settings, args, commonName) {
  return typeof name === 'string' && name.toLowerCase() === 'imran' && isAbitAdLocalRecoveryIdentity(domain, user) &&
    typeof user.hash === 'string' && user.hash.length > 0 && typeof user.salt === 'string' && user.salt.length > 0 &&
    !(user.siteadmin !== 0xFFFFFFFF && (user.siteadmin & 32) !== 0) &&
    settings?.no2factorauth !== true && args?.nousers !== true && typeof commonName === 'string' && commonName.includes('.') &&
    domain.passwordrequirements?.force2factor === true && domain.passwordrequirements.skip2factor === undefined;
}
export const AD_IDENTITY_SOURCE='\n'+adUserFromResult.toString()+'\n'+isAbitAdLocalRecoveryIdentity.toString()+'\n'+canAbitAdLocalRecoveryLogin.toString()+'\n';
export const AD_LDAP_MARKER="            if (domain.ldapoptions.url == 'test') {";
const ERP_PAIRING_SOURCE=[
  "                    if (name.startsWith('erp-pair:')) {",
  "                        const erp = await import(new URL('abit-erp-pairing.mjs', adapterUrl).href);",
  "                        return erp.authenticateErpPairing({email:name.slice(9),password:pass,upnSuffix:configuration.upnSuffix,databasePath:parent.config.settings.abitadloginattemptdatabase});",
  "                    }"
].join('\n');
export const AD_LDAP_SOURCE=[
  "            // ABiT AD: fresh Kerberos credentials and sealed LDAP; no local-password fallback.",
  "            if (domain.auth === 'abit-ad') {",
  "                const adapterUrl = require('url').pathToFileURL(require('path').resolve(__dirname, '../../src/abit-ad-auth.mjs')).href;",
  "                import(adapterUrl).then(async function (adapter) {",
  "                    const v = domain.abitad;",
  "                    const configuration = adapter.validateAdConfiguration({",
  "                        realm:v.realm, upnSuffix:v.upn_suffix, dcHostname:v.dc_hostname, searchBase:v.search_base,",
  "                        domainSid:v.domain_sid, netbiosDomain:v.netbios_domain, requiredGroupSids:v.required_group_sids",
  "                    });",
  ERP_PAIRING_SOURCE,
  "                    const result = await adapter.authenticateAd({username:name, password:pass, configuration:configuration, databasePath:parent.config.settings.abitadloginattemptdatabase});",
  "                    const identity = adUserFromResult(result, configuration);",
  "                    if (!identity) { throw new Error('ABIT_AD_SIGNIN_FAILED'); }",
  "                    return identity;",
  "                }).then(function(identity) { pass = ''; ldapHandler(null, identity); }, function() { pass = ''; ldapHandler(new Error('ABIT_AD_SIGNIN_FAILED')); });",
  "            } else if (domain.ldapoptions.url == 'test') {"
].join('\n');
export const AD_MIGRATION_MARKER="            const strategy = domain.authstrategies[req.user.strategy];";
export const AD_MIGRATION_SOURCE=[
  "            // Temporary migration accepts only an already-existing immutable Google identity.",
  "            if (domain.auth === 'abit-ad' && (domain.abitad_google_migration !== true ||",
  "                req.user.strategy !== 'oidc' || domain.authstrategies?.oidc?.custom?.preset !== 'google' ||",
  "                typeof req.user.sid !== 'string' || !req.user.sid.startsWith('~oidc:') ||",
  "                !Object.prototype.hasOwnProperty.call(obj.users, 'user/' + domain.id + '/' + req.user.sid))) {",
  "                req.session.loginmode = 1; req.session.messageid = 111;",
  "                res.redirect(domain.url + getQueryPortion(req)); return;",
  "            }",
  AD_MIGRATION_MARKER
].join('\n');
const EDITS=[
  ["'use strict';", "'use strict';"+lines(AD_IDENTITY_SOURCE),1],
  ["domain.auth == 'ldap'", "(domain.auth == 'ldap' || domain.auth == 'abit-ad')",9],
  ["domain.auth != 'ldap'", "(domain.auth != 'ldap' && domain.auth != 'abit-ad')",6],
  ["if (domain.newaccountsrights) { user.siteadmin = domain.newaccountsrights; }", "if (domain.auth !== 'abit-ad' && domain.newaccountsrights) { user.siteadmin = domain.newaccountsrights; }",3],
  ["if (usercount == 0) { user.siteadmin = 4294967295;", "if (domain.auth !== 'abit-ad' && usercount == 0) { user.siteadmin = 4294967295;",1],
  ["if (syncExternalUserGroups(domain, user, userMemberships, 'ldap') == true)", "if (domain.auth !== 'abit-ad' && syncExternalUserGroups(domain, user, userMemberships, 'ldap') == true)",2],
  ["if (email) { user['email'] = email; user['emailVerified'] = true; }", "if (email) { user['email'] = email; user['emailVerified'] = (domain.auth !== 'abit-ad'); }",1],
  ["user['emailVerified'] = true;\r\n                        userChanged = true;", "user['emailVerified'] = (domain.auth !== 'abit-ad');\r\n                        userChanged = true;",1],
  [AD_LDAP_MARKER,lines(AD_LDAP_SOURCE),1],
  [AD_MIGRATION_MARKER,lines(AD_MIGRATION_SOURCE),1],
  ["} else if ((domain.auth == 'ldap' || domain.auth == 'abit-ad')) {",
    "} else if ((domain.auth == 'ldap' || domain.auth == 'abit-ad') && !canAbitAdLocalRecoveryLogin(name, domain, obj.users['user/console/imran'], parent.config.settings, obj.args, obj.parent.certificates?.CommonName)) {",1],
  ["function checkUserOneTimePasswordSkip(domain, user, req, loginOptions) {",
    "function checkUserOneTimePasswordSkip(domain, user, req, loginOptions) {\r\n        if (isAbitAdLocalRecoveryIdentity(domain, user) && !(loginOptions && typeof loginOptions.tokenName === 'string')) return null;",1],
  ["function checkUserOneTimePasswordRequired(domain, user, req, loginOptions) {",
    "function checkUserOneTimePasswordRequired(domain, user, req, loginOptions) {\r\n        if (isAbitAdLocalRecoveryIdentity(domain, user) && !(loginOptions && typeof loginOptions.tokenName === 'string')) return userHasSecondFactor(domain, user);",1]
];
function replaceExact(source,before,after,count) {
  if (source.split(before).length-1 !== count) fail('MESH_AD_PATCH_SOURCE','The reviewed AD patch boundary differs from the pinned source.');
  return source.split(before).join(after);
}
export function patchMeshAdSource(value) {
  const source=Buffer.isBuffer(value)?value:Buffer.from(value);
  if(sha256(source)===MESH_AD_PATCH.patchedSha256) return source;
  if(sha256(source)===MESH_AD_PATCH.priorSha256){
    const original=lines(AD_LDAP_SOURCE.replace(ERP_PAIRING_SOURCE+'\n',''));
    const upgraded=Buffer.from(replaceExact(source.toString('utf8'),original,lines(AD_LDAP_SOURCE),1));
    if(sha256(upgraded)!==MESH_AD_PATCH.patchedSha256)fail('MESH_AD_PATCH_RESULT','Unexpected ERP adapter output.',sha256(upgraded));
    new Script(upgraded.toString('utf8'));return upgraded;
  }
  let text=patchMeshOidcSource(source).toString('utf8');
  for(const [before,after,count] of EDITS) text=replaceExact(text,before,after,count);
  const patched=Buffer.from(text,'utf8'),actual=sha256(patched);
  if(actual!==MESH_AD_PATCH.patchedSha256) fail('MESH_AD_PATCH_RESULT','Direct AD patch output differs from the reviewed bytes.',actual);
  new Script(text,{filename:'webserver.js'}); return patched;
}
export function restoreGoogleOidcSource(value) {
  const source=Buffer.isBuffer(value)?value:Buffer.from(value);
  if(sha256(source)===MESH_OIDC_PATCH.patchedSha256) return source;
  if(sha256(source)!==MESH_AD_PATCH.patchedSha256) fail('MESH_AD_PATCH_HASH','Unknown native source; rollback is blocked.');
  let text=source.toString('utf8');
  for(const [before,after,count] of [...EDITS].reverse()) text=replaceExact(text,after,before,count);
  const restored=Buffer.from(text,'utf8');
  if(sha256(restored)!==MESH_OIDC_PATCH.patchedSha256) fail('MESH_AD_PATCH_RESULT','Google rollback output differs from the reviewed bytes.');
  return restored;
}

const USER_EDITS=[
  ["(domain.auth == 'ldap')", "((domain.auth == 'ldap') || (domain.auth == 'abit-ad'))",4],
  ["(domain.auth != 'ldap')", "((domain.auth != 'ldap') && (domain.auth != 'abit-ad'))",2],
  ["(newuserdomain.auth == 'ldap')", "((newuserdomain.auth == 'ldap') || (newuserdomain.auth == 'abit-ad'))",1],
  ["(ugrpdomain.auth != 'ldap')", "((ugrpdomain.auth != 'ldap') && (ugrpdomain.auth != 'abit-ad'))",1]
];
export function patchMeshAdUserSource(value) {
  const source=Buffer.isBuffer(value)?value:Buffer.from(value),hash=sha256(source);
  if(hash===MESH_AD_PATCH.userPatchedSha256)return source;
  if(hash!==MESH_AD_PATCH.userOriginalSha256)fail('MESH_AD_PATCH_HASH','Unknown native user-management source.');
  let text=source.toString('utf8');
  for(const [before,after,count] of USER_EDITS)text=replaceExact(text,before,after,count);
  const patched=Buffer.from(text,'utf8'),actual=sha256(patched);
  if(actual!==MESH_AD_PATCH.userPatchedSha256)fail('MESH_AD_PATCH_RESULT','Direct AD user-management patch differs from the reviewed bytes.',actual);
  new Script(text,{filename:'meshuser.js'});return patched;
}
export function restoreMeshAdUserSource(value) {
  const source=Buffer.isBuffer(value)?value:Buffer.from(value),hash=sha256(source);
  if(hash===MESH_AD_PATCH.userOriginalSha256)return source;
  if(hash!==MESH_AD_PATCH.userPatchedSha256)fail('MESH_AD_PATCH_HASH','Unknown native user-management source; rollback is blocked.');
  let text=source.toString('utf8');
  for(const [before,after,count] of [...USER_EDITS].reverse())text=replaceExact(text,after,before,count);
  const restored=Buffer.from(text,'utf8');
  if(sha256(restored)!==MESH_AD_PATCH.userOriginalSha256)fail('MESH_AD_PATCH_RESULT','Native user-management rollback failed verification.');
  return restored;
}
async function snapshot(meshRoot) {
  const root=path.resolve(meshRoot??path.dirname(require.resolve('meshcentral/package.json')));
  const sourcePath=path.join(root,'webserver.js'),userPath=path.join(root,'meshuser.js'),packagePath=path.join(root,'package.json');
  const [packageStat,sourceStat,userStat]=await Promise.all([lstat(packagePath),lstat(sourcePath),lstat(userPath)]);
  if([packageStat,sourceStat,userStat].some(stat=>!stat.isFile()||stat.isSymbolicLink())||
      packageStat.size>1048576||sourceStat.size>16*1024*1024||userStat.size>16*1024*1024)fail('MESH_AD_PATCH_FILE','Native metadata and sources must be bounded regular files.');
  const [packageBytes,source,userSource]=await Promise.all([readFile(packagePath),readFile(sourcePath),readFile(userPath)]);
  let metadata;try{metadata=JSON.parse(packageBytes.toString('utf8'));}catch{fail('MESH_AD_PATCH_VERSION','Native metadata is invalid.');}
  if(metadata.name!=='meshcentral'||metadata.version!==MESH_AD_PATCH.meshVersion)fail('MESH_AD_PATCH_VERSION','Direct AD requires the pinned MeshCentral version.');
  const sourceSha256=sha256(source),userSha256=sha256(userSource);
  if(![MESH_OIDC_PATCH.originalSha256,MESH_OIDC_PATCH.patchedSha256,MESH_AD_PATCH.priorSha256,MESH_AD_PATCH.patchedSha256].includes(sourceSha256)||
      ![MESH_AD_PATCH.userOriginalSha256,MESH_AD_PATCH.userPatchedSha256].includes(userSha256))fail('MESH_AD_PATCH_HASH','Unknown native source; startup and patching are blocked.');
  const webPatched=sourceSha256===MESH_AD_PATCH.patchedSha256,userPatched=userSha256===MESH_AD_PATCH.userPatchedSha256;
  return {root,sourcePath,userPath,source,userSource,sourceStat,userStat,sourceSha256,userSha256,
    state:webPatched&&userPatched?'patched':!webPatched&&!userPatched?'unpatched':'partial'};
}
const describe=s=>({patchId:MESH_AD_PATCH.patchId,meshVersion:MESH_AD_PATCH.meshVersion,state:s.state,
  sourceSha256:s.sourceSha256,userSha256:s.userSha256,expectedPatchedSha256:MESH_AD_PATCH.patchedSha256,
  expectedUserPatchedSha256:MESH_AD_PATCH.userPatchedSha256});
export async function inspectAdPatch({meshRoot}={}){return describe(await snapshot(meshRoot));}
export async function verifyAdPatch(options={}){
  const result=await inspectAdPatch(options);
  if(result.state!=='patched')fail('MESH_AD_PATCH_REQUIRED','Apply both reviewed direct AD native guards before company sign-in.');
  return result;
}
export async function applyAdPatch({meshRoot,restoreGoogle=false}={}){
  const before=await snapshot(meshRoot),desired=restoreGoogle?MESH_OIDC_PATCH.patchedSha256:MESH_AD_PATCH.patchedSha256,
    desiredUser=restoreGoogle?MESH_AD_PATCH.userOriginalSha256:MESH_AD_PATCH.userPatchedSha256;
  if(before.sourceSha256===desired&&before.userSha256===desiredUser)return {...describe(before),changed:false,restoredGoogle:restoreGoogle};
  const edits=[
    {target:before.userPath,bytes:restoreGoogle?restoreMeshAdUserSource(before.userSource):patchMeshAdUserSource(before.userSource),stat:before.userStat},
    {target:before.sourcePath,bytes:restoreGoogle?restoreGoogleOidcSource(before.source):patchMeshAdSource(before.source),stat:before.sourceStat}
  ],temporary=new Set();
  try{
    for(const edit of edits){
      edit.staged=path.join(before.root,'.abit-mesh-ad-'+randomBytes(12).toString('hex')+'.tmp');
      const h=await open(edit.staged,'wx',edit.stat.mode&0o777);temporary.add(edit.staged);
      try{await h.writeFile(edit.bytes);await h.sync();}finally{await h.close();}
    }
    const fresh=await snapshot(before.root);
    if(fresh.sourceSha256!==before.sourceSha256||fresh.userSha256!==before.userSha256||
        fresh.sourceStat.ino!==before.sourceStat.ino||fresh.userStat.ino!==before.userStat.ino)fail('MESH_AD_PATCH_CHANGED','Native source changed during AD patch preparation.');
    // Both sources are staged before replacement. An interrupted replacement is a
    // recognized partial state and startup refuses it until explicit recovery.
    for(const edit of edits){await rename(edit.staged,edit.target);temporary.delete(edit.staged);}
    const after=await snapshot(before.root);
    if(after.sourceSha256!==desired||after.userSha256!==desiredUser)fail('MESH_AD_PATCH_RESULT','Written direct AD native guards failed verification.');
    return {...describe(after),changed:true,restoredGoogle:restoreGoogle};
  }finally{for(const filename of temporary)await rm(filename,{force:true});}
}
async function main(args){
  if(args.length!==1||!['--check','--apply','--restore-google'].includes(args[0]))fail('MESH_AD_PATCH_USAGE','Use --check, --apply or --restore-google.');
  const result=args[0]==='--check'?await verifyAdPatch():await applyAdPatch({restoreGoogle:args[0]==='--restore-google'});
  process.stdout.write(JSON.stringify(result)+'\n');
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))main(process.argv.slice(2)).catch(error=>{
  process.stderr.write(JSON.stringify({code:error instanceof MeshAdPatchError?error.code:'MESH_AD_PATCH_FAILED'})+'\n');process.exitCode=1;
});
