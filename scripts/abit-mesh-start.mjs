/**
 * Pinned MeshCentral foreground launcher for the generated ABiT local-Mesh profile.
 * --check performs read-only preflight. No dependency installation or service creation.
 */
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { createRequire } from 'node:module';
import { spawn, execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { MESH_SECURITY_PATCH, MeshSecurityPatchError, verifySecurityPatch } from './abit-mesh-security-patch.mjs';
import { MESH_OIDC_PATCH, MeshOidcPatchError, verifyOidcPatch } from './abit-mesh-oidc-patch.mjs';
import { MESH_ENTRA_OIDC_PATCH, MeshEntraPatchError, verifyEntraOidcPatch } from './abit-mesh-entra-patch.mjs';
import { validateEntraConfiguration } from '../src/abit-entra-profile.mjs';
import { adConfigurationFromNative, adNativeConfiguration } from '../src/abit-ad-profile.mjs';
import { verifyAdRuntime } from '../src/abit-ad-auth.mjs';
import { assertAdLoginBudget, AD_LOGIN_ATTEMPTS, AD_LOGIN_WINDOW_MS } from '../src/abit-ad-login-budget.mjs';
import { MESH_AD_PATCH, MeshAdPatchError, verifyAdPatch } from './abit-mesh-ad-patch.mjs';

import { MESH_DEVICE_ADMISSION_PATCH, verifyDeviceAdmissionPatch } from './abit-mesh-device-admission-patch.mjs';
import admission from '../src/abit-device-admission.cjs';

import { verifyRdpTrustIfMarked } from './abit-mesh-rdp-trust-patch.mjs';

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MESH_VERSION = '1.3.2';
const WINDOWS_PINS = { 'node-windows': '1.0.0-beta.8', 'loadavg-windows': '1.1.1' };
const APPROVED_BASE_OVERRIDES = { ws: '8.23.2', 'node-forge': '1.4.5' };
const GOOGLE_OIDC_PINS = { 'openid-client': '5.7.1', passport: '0.7.0', 'connect-flash': '0.1.1' };
export class MeshStartError extends Error {
  constructor(code, message) { super(message); this.name = 'MeshStartError'; this.code = code; }
}
function fail(code, message) { throw new MeshStartError(code, message); }
export function assertHubNodeVersion(version = process.versions.node) {
  const match = /^(\d+)\.(\d+)\.(\d+)$/.exec(version);
  const parts = match?.slice(1).map(Number);
  if (!parts || parts[0] < 22 || (parts[0] === 22 && (parts[1] < 21 || (parts[1] === 21 && parts[2] < 1)))) {
    fail('NODE_VERSION', 'The ABiT hub requires Node22.21.1 or newer; use the tested Node24 family.');
  }
}
async function verifyMeshEntry(meshEntry, securityVerifier) {
  let result;
  try { result = await securityVerifier({ meshRoot: path.dirname(meshEntry) }); }
  catch (error) {
    if (error instanceof MeshSecurityPatchError) throw error;
    fail('MESH_SECURITY_PATCH_FAILED', 'The reviewed Mesh security patch could not be verified.');
  }
  if (result?.state !== 'patched' || result.meshVersion !== MESH_VERSION || result.sourceSha256 !== MESH_SECURITY_PATCH.patchedSha256) {
    fail('MESH_SECURITY_PATCH_REQUIRED', 'Apply the reviewed ABiT Mesh security patch after npm ci and before startup.');
  }
  return { patchId: result.patchId, state: result.state, sourceSha256: result.sourceSha256 };
}
async function verifyGoogleOidcEntry(meshEntry, oidcVerifier) {
  let result;
  try { result = await oidcVerifier({ meshRoot: path.dirname(meshEntry) }); }
  catch (error) {
    if (error instanceof MeshOidcPatchError) throw error;
    fail('MESH_OIDC_PATCH_FAILED', 'The Google OIDC hardening could not be verified.');
  }
  if (result?.state !== 'patched' || result.meshVersion !== MESH_VERSION || result.sourceSha256 !== MESH_OIDC_PATCH.patchedSha256) {
    fail('MESH_OIDC_PATCH_REQUIRED', 'Apply the reviewed Google OIDC patch before enabling Google sign-in.');
  }
  return { patchId: result.patchId, state: result.state, sourceSha256: result.sourceSha256 };
}
async function verifyEntraOidcEntry(meshEntry, verifier) {
  let result;
  try { result = await verifier({ meshRoot: path.dirname(meshEntry) }); }
  catch (error) {
    if (error instanceof MeshEntraPatchError) throw error;
    fail('MESH_ENTRA_PATCH_FAILED', 'The Entra OIDC hardening could not be verified.');
  }
  if (result?.state !== 'patched' || result.meshVersion !== MESH_VERSION || result.sourceSha256 !== MESH_ENTRA_OIDC_PATCH.patchedSha256) {
    fail('MESH_ENTRA_PATCH_REQUIRED', 'Apply the reviewed Entra OIDC patch before enabling work-account sign-in.');
  }
  return { patchId: result.patchId, state: result.state, sourceSha256: result.sourceSha256 };
}
async function verifyAdEntry(meshEntry, verifier) {
  let result;
  try { result = await verifier({ meshRoot: path.dirname(meshEntry) }); }
  catch (error) {
    if (error instanceof MeshAdPatchError) throw error;
    fail('MESH_AD_PATCH_FAILED', 'The reviewed direct AD native adapter could not be verified.');
  }
  if (result?.state !== 'patched' || result.meshVersion !== MESH_VERSION || result.sourceSha256 !== MESH_AD_PATCH.patchedSha256 || result.userSha256 !== MESH_AD_PATCH.userPatchedSha256) {
    fail('MESH_AD_PATCH_REQUIRED', 'Apply the reviewed direct AD native adapter before enabling company sign-in.');
  }
  return { patchId:result.patchId, state:result.state, sourceSha256:result.sourceSha256, userSha256:result.userSha256 };
}
async function verifyAdRuntimeEntry(verifier) {
  let result;
  try { result = await verifier(); } catch { fail('AD_RUNTIME_REQUIRED', 'The protected online AD runtime and independent KDC verifier must be installed before company sign-in.'); }
  if (result?.ready !== true || result.version !== 1) fail('AD_RUNTIME_REQUIRED', 'The protected online AD runtime did not confirm readiness.');
  return {ready:true, version:1};
}
async function verifyAdLoginBudgetEntry(databasePath, verifier) {
  let result;
  try { result = await verifier(databasePath); } catch { fail('AD_LOGIN_BUDGET_REQUIRED', 'Initialize the shared private auth database and durable AD login budget before company sign-in.'); }
  if (result?.ready !== true || result.version !== 1 || result.attempts !== AD_LOGIN_ATTEMPTS || result.windowMs !== AD_LOGIN_WINDOW_MS) fail('AD_LOGIN_BUDGET_REQUIRED', 'The shared AD login budget did not confirm the reviewed policy.');
  return {ready:true, version:1, attempts:AD_LOGIN_ATTEMPTS, windowMs:AD_LOGIN_WINDOW_MS};
}
async function verifyDeviceAdmissionEntry(meshEntry, databasePath, verifier, registryVerifier) {
  const result = await verifier({ meshRoot: path.dirname(meshEntry) });
  if (result?.state !== 'patched' || result.meshVersion !== MESH_VERSION || result.sourceSha256 !== MESH_DEVICE_ADMISSION_PATCH.patchedSha256 || result.guardSha256 !== MESH_DEVICE_ADMISSION_PATCH.guardSha256) fail('MESH_ADMISSION_PATCH_REQUIRED', 'Apply the reviewed native admission patch before device pairing.');
  assertNoLinks(databasePath);
  const registry = registryVerifier(databasePath);
  if (registry?.ready !== true || registry.schema !== 1) fail('MESH_ADMISSION_REGISTRY_REQUIRED', 'Initialize the private admission registry before startup.');
  return { patchId: result.patchId, state: result.state, sourceSha256: result.sourceSha256, guardSha256: result.guardSha256 };
}
function normalized(value) {
  if (Array.isArray(value)) return value.map(normalized);
  if (!value || typeof value !== 'object') return value;
  const result = Object.create(null);
  for (const [key, item] of Object.entries(value)) {
    const lower = key.toLowerCase();
    if (['__proto__', 'prototype', 'constructor'].includes(lower) || Object.hasOwn(result, lower)) fail('CONFIG_INVALID', 'Configuration contains ambiguous or unsafe keys.');
    result[lower] = normalized(item);
  }
  return result;
}
function assertNoLinks(target) {
  let current = path.resolve(target);
  while (current !== path.dirname(current)) {
    if (fs.existsSync(current) && fs.lstatSync(current).isSymbolicLink()) fail('PRIVATE_PATH_REQUIRED', 'Mesh private paths cannot cross a symbolic link or junction.');
    current = path.dirname(current);
  }
}
export function windowsPrivateAclVerifierSource() {
  return String.raw`function Assert-AbitPrivateAcl($acl) {
 $identity=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
 $allowed=@($identity,'S-1-5-18','S-1-5-32-544')
 if($null -eq $acl -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $identity){throw 'Private owner mismatch'}
 $descriptor=New-Object Security.AccessControl.RawSecurityDescriptor($acl.GetSecurityDescriptorBinaryForm(),0)
 if($null -eq $descriptor.DiscretionaryAcl){throw 'Null private DACL'}
 $allows=0
 foreach($rule in $acl.Access){
  if($rule.AccessControlType -eq 'Allow'){
   $allows++
   if($allowed -notcontains $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value){throw 'Nonprivate ACL'}
  }
 }
 if($allows -lt 1){throw 'Empty private allowlist'}
}`;
}

export function assertPrivateMeshDirectory(directory) {
  assertNoLinks(directory);
  if (!fs.lstatSync(directory).isDirectory()) fail('PRIVATE_PATH_REQUIRED', 'Mesh datapath must be an existing private directory.');
  if (process.platform === 'win32') {
    const script = [
      "$ErrorActionPreference='Stop'", windowsPrivateAclVerifierSource(),
      "$root=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__PATH__'))",
      "$queue=New-Object 'System.Collections.Generic.Stack[string]'; $queue.Push($root); $count=0",
      "while($queue.Count -gt 0){",
      " $item=Get-Item -LiteralPath ($queue.Pop()) -Force; $count++; if($count -gt 100000){throw 'Private tree limit'}",
      " if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Reparse point'}",
      " $acl=Get-Acl -LiteralPath $item.FullName",
      " Assert-AbitPrivateAcl $acl",
      " if($item.PSIsContainer){foreach($child in Get-ChildItem -LiteralPath $item.FullName -Force){$queue.Push($child.FullName)}}",
      "}", "'private-acl-verified'"
    ].join('\n').replace('__PATH__', Buffer.from(directory, 'utf8').toString('base64'));
    try {
      execFileSync('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], { windowsHide: true, timeout: 30000, stdio: 'pipe' });
    } catch { fail('PRIVATE_PATH_REQUIRED', 'Mesh datapath ACL must admit only this service identity, SYSTEM and Administrators.'); }
  } else {
    const pending = [directory]; let count = 0;
    while (pending.length) {
      const target = pending.pop(), stat = fs.lstatSync(target);
      if (++count > 100000 || stat.isSymbolicLink() || (!stat.isDirectory() && !stat.isFile())) fail('PRIVATE_PATH_REQUIRED', 'Mesh private directory contains an unsupported entry.');
      if ((stat.mode & 0o077) !== 0 || stat.uid !== process.getuid()) fail('PRIVATE_PATH_REQUIRED', 'Mesh files must be owner-only and owned by the service identity.');
      if (stat.isDirectory()) for (const name of fs.readdirSync(target)) pending.push(path.join(target, name));
    }
  }
}
function has(value) { return value !== undefined && value !== null; }
function exactKeys(value, keys) {
  return !!value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
function validateGoogleOidc(domain, origin) {
  const strategies = domain.authstrategies;
  if (!exactKeys(strategies, ['oidc'])) fail('DEPENDENCY_REVIEW_REQUIRED', 'Only the reviewed Google OIDC strategy is available.');
  const oidc = strategies.oidc;
  if (!exactKeys(oidc, ['client', 'custom', 'newaccounts', 'newaccountsrights']) ||
      !exactKeys(oidc.client, ['client_id', 'client_secret', 'redirect_uri']) ||
      !exactKeys(oidc.custom, ['preset']) || oidc.custom.preset !== 'google' ||
      oidc.newaccounts !== true || !Array.isArray(oidc.newaccountsrights) || oidc.newaccountsrights.length !== 0) {
    fail('GOOGLE_OIDC_CONFIG', 'Google OIDC must use its reviewed preset without privilege or provider overrides.');
  }
  const client = oidc.client;
  if (typeof client.client_id !== 'string' || client.client_id.length > 256 || !/^[0-9]+(?:-[A-Za-z0-9_-]+)?\.apps\.googleusercontent\.com$/.test(client.client_id) ||
      typeof client.client_secret !== 'string' || !/^[\x21-\x7e]{1,4096}$/.test(client.client_secret) ||
      client.redirect_uri !== origin + '/console/auth-oidc-callback') {
    fail('GOOGLE_OIDC_CONFIG', 'Google OIDC requires a complete private client and the exact public callback.');
  }
  const defaultRights = domain.newaccountsrights;
  if (domain.newaccounts !== false || (has(defaultRights) && defaultRights !== 0 && !(Array.isArray(defaultRights) && defaultRights.length === 0)) ||
      has(domain.newaccountsusergroups) || has(domain.newaccountrealms)) {
    fail('GOOGLE_OIDC_CONFIG', 'Google users must start without server rights or automatic group membership.');
  }
}
function validateEntraOidc(domain, origin) {
  const strategies = domain.authstrategies;
  if (!exactKeys(strategies, ['oidc'])) fail('ENTRA_OIDC_CONFIG', 'Entra must be the only reviewed native console strategy.');
  const oidc = strategies.oidc;
  if (!exactKeys(oidc, ['client', 'custom', 'newaccounts', 'newaccountsrights']) ||
      !exactKeys(oidc.client, ['client_id', 'client_secret', 'redirect_uri']) ||
      !exactKeys(oidc.custom, ['preset', 'tenant_id', 'abit_required_groups', 'abit_upn_domains']) ||
      oidc.custom.preset !== 'azure' || oidc.newaccounts !== true ||
      !Array.isArray(oidc.newaccountsrights) || oidc.newaccountsrights.length !== 0) fail('ENTRA_OIDC_CONFIG', 'Entra must use its reviewed tenant profile without privilege or provider overrides.');
  let config;
  try { config = validateEntraConfiguration({ tenantId: oidc.custom.tenant_id, clientId: oidc.client.client_id, requiredGroupIds: oidc.custom.abit_required_groups, upnDomains: oidc.custom.abit_upn_domains }); }
  catch { fail('ENTRA_OIDC_CONFIG', 'Entra tenant, client, member-domain or group policy is invalid.'); }
  if (config.tenantId !== oidc.custom.tenant_id || config.clientId !== oidc.client.client_id ||
      JSON.stringify(config.requiredGroupIds) !== JSON.stringify(oidc.custom.abit_required_groups) ||
      JSON.stringify(config.upnDomains) !== JSON.stringify(oidc.custom.abit_upn_domains) ||
      typeof oidc.client.client_secret !== 'string' || !/^[\x21-\x7e]{1,4096}$/.test(oidc.client.client_secret) ||
      oidc.client.redirect_uri !== origin + '/console/auth-oidc-callback') fail('ENTRA_OIDC_CONFIG', 'Entra requires canonical policy values, a private credential and the exact callback.');
  const defaults = domain.newaccountsrights;
  if (domain.newaccounts !== false || (has(defaults) && defaults !== 0 && !(Array.isArray(defaults) && defaults.length === 0)) ||
      has(domain.newaccountsusergroups) || has(domain.newaccountrealms)) fail('ENTRA_OIDC_CONFIG', 'Work accounts must begin without automatic server or administrator grants.');
  return config;
}
function validateAdDomain(domain) {
  let configuration;
  try { configuration = adConfigurationFromNative(domain.abitad); }
  catch { fail('AD_AUTH_CONFIG', 'Direct AD requires its complete pinned realm, DC, domain SID and group policy.'); }
  if (JSON.stringify(domain.abitad) !== JSON.stringify(adNativeConfiguration(configuration))) {
    // Object key order is immaterial; values must still be in the reviewed canonical form.
    const expected = adNativeConfiguration(configuration);
    if (Object.keys(expected).some(key => JSON.stringify(expected[key]) !== JSON.stringify(domain.abitad[key]))) fail('AD_AUTH_CONFIG', 'Direct AD policy values must be canonical.');
  }
  const mapping = { ldapuserkey:'abitImmutableId', ldapusername:'samAccountName', ldapuseremail:'userPrincipalName', ldapuserrealname:'displayName' };
  if (Object.entries(mapping).some(([key,value]) => domain[key] !== value) ||
      Object.keys(domain).some(key => key.startsWith('ldap') && !Object.hasOwn(mapping,key))) fail('AD_AUTH_CONFIG', 'Direct AD must use the reviewed immutable SID mapping without LDAP bind, grant or debug overrides.');
  const defaults = domain.newaccountsrights;
  if (domain.newaccounts !== false || (has(defaults) && defaults !== 0 && !(Array.isArray(defaults) && defaults.length === 0)) ||
      has(domain.newaccountsusergroups) || has(domain.newaccountrealms) ||
      (has(domain.abitad_google_migration) && domain.abitad_google_migration !== true)) fail('AD_AUTH_CONFIG', 'Direct AD accounts must start without automatic server or administrator grants.');
  const migration = domain.abitad_google_migration === true;
  if (migration !== has(domain.authstrategies) || (migration && domain.authstrategies?.oidc?.custom?.preset !== 'google')) fail('AD_AUTH_CONFIG', 'Google migration requires an explicit reviewed existing-account-only profile.');
  return configuration;
}
export function validateMeshConfiguration(input, dataPath) {
  const config = normalized(input);
  if (!config || typeof config !== 'object' || Array.isArray(config)) fail('CONFIG_INVALID', 'Mesh configuration must be an object.');
  const s = config.settings, domains = config.domains;
  if (!s || !domains || !domains.console || Object.keys(domains).some(name => !['', 'console'].includes(name) && !name.startsWith('_'))) fail('CONFIG_INVALID', 'The generated console-domain Mesh configuration is required.');
  const administrative = /^(?:x?install|x?uninstall|start|stop|restart|createaccount|resetaccount|adminaccount|admin|unadmin|deletedomain|deletedefaultdomain|removesubdomain|nousers|user|name|domain|email|pass|token|unsealkey|logintoken|logintokenkey|logintokengen|mailtokengen|loadconfigfromdb|configfile|configkey|npmpath|recordencryptionrecode|setuptelegram|removetestagents|agentupdatetest|hashpassword|hashpass|indexmcrec|dumpcores|dev|translate|migratevolumeinfo|help|launch|show.*|listuserids|clearpower|db.*|vault.*)$/;
  if (Object.keys(s).some(key => administrative.test(key))) fail('CONFIG_INVALID', 'Administrative commands and startup overrides are not allowed inside this server configuration.');
  const loopback = new Set(['127.0.0.1', '::1', 'localhost']);
  if (!loopback.has(s.portbind) || !loopback.has(s.agentportbind) || s.agentporttls !== false) fail('LOOPBACK_REQUIRED', 'Mesh web and native listeners must bind loopback; native TLS is offloaded only there.');
  if (typeof s.tlsoffload !== 'string' || !s.tlsoffload.split(',').every(ip => loopback.has(ip.trim()))) fail('LOOPBACK_REQUIRED', 'TLS offload must trust only explicit loopback addresses.');
  if (has(s.trustedproxy) && (typeof s.trustedproxy !== 'string' || !s.trustedproxy.split(',').every(ip => loopback.has(ip.trim())))) fail('LOOPBACK_REQUIRED', 'Trusted proxy addresses must stay on loopback.');
  for (const port of [s.port, s.agentport]) if (!Number.isInteger(port) || port < 1024 || port > 65535) fail('CONFIG_INVALID', 'Mesh private listener ports must be unprivileged TCP ports.');
  if (s.port === s.agentport || s.redirport !== 0 || s.mpsport !== 0 || s.exactports !== true || s.wanonly !== true) fail('CONFIG_INVALID', 'Use distinct exact private ports with redirect and AMT listeners disabled.');
  if (s.selfupdate !== false || s.noagentupdate !== 1 || s.lockagentdownload !== true || s.ignoreagenthashcheck || s.no2factorauth === true || s.debug) fail('CONFIG_INVALID', 'Controlled updates, locked downloads, MFA and agent certificate validation are required.');
  let cert;
  try { cert = new URL(domains.console.certurl); } catch { fail('CONFIG_INVALID', 'The console domain needs its external HTTPS certUrl.'); }
  if (cert.protocol !== 'https:' || cert.username || cert.password || cert.pathname !== '/' || cert.search || cert.hash || loopback.has(cert.hostname)) fail('CONFIG_INVALID', 'certUrl must be the approved public HTTPS origin.');
  if (s.cert !== cert.hostname || s.agentaliasdns !== cert.hostname || s.aliasport !== Number(cert.port || 443) || s.agentaliasport !== Number(cert.port || 443)) fail('CONFIG_INVALID', 'Public certificate, native aliases and advertised ports must match certUrl.');
  const d = domains.console;
  if (!Array.isArray(d.allowedorigin) || !d.allowedorigin.includes(cert.hostname) || !d.allowedorigin.includes('127.0.0.1') || d.allowedorigin.some(host => ![cert.hostname, '127.0.0.1'].includes(host))) fail('CONFIG_INVALID', 'Console allowedOrigin must contain only the public host and private adapter hostname.');
  if (d.passwordrequirements?.force2factor !== true || has(d.passwordrequirements?.skip2factor) || d.ignoreagenthashcheck) fail('CONFIG_INVALID', 'Console MFA and certificate checks cannot be bypassed.');
  if (has(s.datapath) && path.resolve(s.datapath) !== dataPath) fail('CONFIG_INVALID', 'Configuration must not override the explicit private datapath.');
  if (typeof s.filespath !== 'string' || !path.isAbsolute(s.filespath)) fail('CONFIG_INVALID', 'filesPath must be an absolute private child directory.');
  const filesRelative = path.relative(dataPath, path.resolve(s.filespath));
  if (!filesRelative || filesRelative.startsWith('..') || path.isAbsolute(filesRelative)) fail('CONFIG_INVALID', 'filesPath must remain beneath the private datapath.');
  assertNoLinks(s.filespath);

  // These features invoke additional upstream npm installs. Extend only after a pinned dependency review.
  const integrations = ['mqtt', 'mysql', 'mongodb', 'xmongodb', 'postgres', 'mariadb', 'acebase', 'sqlite3', 'vault', 'plugins', 'prometheus'];
  if (integrations.some(key => has(s[key])) || ['crowdsec', 'webpush'].some(key => typeof s[key] === 'object') || s.desktopmultiplex === true || s.heapdump === true || s.syslog || s.syslogjson || s.syslogtcp || typeof s.autobackup === 'object') fail('DEPENDENCY_REVIEW_REQUIRED', 'Optional Mesh integrations require an explicit pinned dependency review before startup.');
  if (['letsencrypt', 'smtp', 'sendmail', 'sendgrid', 'sms', 'messaging', 'firebase'].some(key => has(config[key]))) fail('DEPENDENCY_REVIEW_REQUIRED', 'External Mesh integrations are outside this launcher profile.');
  let googleOidc = false, entraOidc = false, entraConfiguration, adConfiguration, adGoogleMigration = false;
  for (const [name, domain] of Object.entries(domains)) {
    if (!domain || typeof domain !== 'object') continue;
    if (domain.auth === 'abit-ad') {
      if (name !== 'console') fail('AD_AUTH_CONFIG', 'Direct AD is supported only in the reviewed console domain.');
      adConfiguration = validateAdDomain(domain); adGoogleMigration = domain.abitad_google_migration === true;
    } else if (has(domain.abitad) || has(domain.abitad_google_migration) || Object.keys(domain).some(key => key.startsWith('ldap'))) {
      fail('AD_AUTH_CONFIG', 'Directory metadata requires the reviewed direct AD authentication mode.');
    }
    if (has(domain.authstrategies)) {
      if (name !== 'console') fail('DEPENDENCY_REVIEW_REQUIRED', 'OIDC is supported only in the reviewed console domain.');
      if (domain.authstrategies?.oidc?.custom?.preset === 'azure') {
        entraConfiguration = validateEntraOidc(domain, cert.origin); entraOidc = true;
      } else { validateGoogleOidc(domain, cert.origin); googleOidc = true; }
    }
    if ((domain.auth && domain.auth !== 'abit-ad') || ['smtp', 'sendmail', 'sendgrid', 'yubikey', 'sessionrecording'].some(key => has(domain[key])) || domain.ssh === true || (has(domain.newaccountscaptcha) && domain.newaccountscaptcha !== false) || domain.passwordrequirements?.bancommonpasswords === true || typeof domain.duo2factor === 'object') fail('DEPENDENCY_REVIEW_REQUIRED', 'Optional domain integrations require a pinned dependency review.');
  }
  if ((googleOidc || entraOidc || adConfiguration) && domains['']?.newaccounts !== false) fail('GOOGLE_OIDC_CONFIG', 'Public password registration must remain disabled.');
  let adLoginAttemptDatabase;
  if (adConfiguration) {
    const expected = path.join(dataPath, 'gateway', 'auth.sqlite');
    if (typeof s.abitadloginattemptdatabase !== 'string' || !path.isAbsolute(s.abitadloginattemptdatabase) ||
        path.resolve(s.abitadloginattemptdatabase) !== expected) fail('AD_AUTH_CONFIG', 'AD login attempts must use the generated private gateway auth.sqlite path.');
    adLoginAttemptDatabase = expected;
    assertNoLinks(adLoginAttemptDatabase);
  } else if (has(s.abitadloginattemptdatabase)) fail('AD_AUTH_CONFIG', 'The AD login budget requires the reviewed direct AD authentication mode.');
  let deviceAdmissionDatabase;
  if (has(s.abitdeviceadmissiondatabase)) {
    if (typeof s.abitdeviceadmissiondatabase !== 'string' || !path.isAbsolute(s.abitdeviceadmissiondatabase) || path.basename(s.abitdeviceadmissiondatabase) !== 'auth.sqlite') fail('MESH_ADMISSION_CONFIG', 'Admission must use the absolute private gateway auth.sqlite path.');
    deviceAdmissionDatabase = path.resolve(s.abitdeviceadmissiondatabase);
    assertNoLinks(deviceAdmissionDatabase);
    if (adLoginAttemptDatabase && deviceAdmissionDatabase !== adLoginAttemptDatabase) fail('AD_AUTH_CONFIG', 'AD credential attempts and device admission must share the same private auth database.');
  }
  return { publicUrl: cert.origin, meshPort: s.port, agentPort: s.agentport, googleOidc, ...(entraOidc ? { entraOidc, entra: entraConfiguration } : {}), ...(adConfiguration ? { adAuth:true, ad:adConfiguration, adGoogleMigration, adLoginAttemptDatabase } : {}), ...(deviceAdmissionDatabase ? { deviceAdmissionDatabase } : {}) };
}
function packageMetadata(name, from) {
  const requireFrom = createRequire(from);
  let filename;
  try { filename = requireFrom.resolve(name + '/package.json'); }
  catch (error) {
    if (error.code !== 'ERR_PACKAGE_PATH_NOT_EXPORTED') fail('DEPENDENCY_MISSING', 'Required package is unavailable: ' + name + '. Run the approved npm ci before startup.');
    let directory;
    try { directory = path.dirname(requireFrom.resolve(name)); } catch { fail('DEPENDENCY_MISSING', 'Required package is unavailable: ' + name + '.'); }
    while (directory !== path.dirname(directory)) {
      const candidate = path.join(directory, 'package.json');
      if (fs.existsSync(candidate)) {
        const value = JSON.parse(fs.readFileSync(candidate, 'utf8'));
        if (value.name === name) { filename = candidate; break; }
      }
      directory = path.dirname(directory);
    }
  }
  if (!filename) fail('DEPENDENCY_MISSING', 'Package metadata is unavailable: ' + name + '.');
  return { ...JSON.parse(fs.readFileSync(filename, 'utf8')), filename };
}
export function inspectMeshDependencies({ root = repository, platform = process.platform, env = process.env, lookup = packageMetadata, googleOidc = false, entraOidc = false } = {}) {
  const mesh = lookup('meshcentral', path.join(root, 'package.json'));
  if (mesh.version !== MESH_VERSION) fail('DEPENDENCY_VERSION', 'MeshCentral must be pinned to ' + MESH_VERSION + '.');
  const required = { ...mesh.dependencies, ...APPROVED_BASE_OVERRIDES, ...(platform === 'win32' ? WINDOWS_PINS : {}), ...((googleOidc || entraOidc) ? GOOGLE_OIDC_PINS : {}) };
  if (env.HTTP_PROXY || env.HTTPS_PROXY || env.http_proxy || env.https_proxy) required['https-proxy-agent'] = '7.0.6';
  for (const [name, version] of Object.entries(required)) {
    const installed = lookup(name, mesh.filename);
    if (installed.version !== version) fail('DEPENDENCY_VERSION', 'Installed version must match the reviewed pin for ' + name + ': ' + version + '.');
  }
  return { meshEntry: path.join(path.dirname(mesh.filename), 'meshcentral.js'), meshVersion: mesh.version, checkedDependencyCount: Object.keys(required).length };
}
export async function preflightMesh({ configPath, root = repository, platform = process.platform, env = process.env, lookup, privacyCheck = assertPrivateMeshDirectory, securityVerifier = verifySecurityPatch, oidcVerifier = verifyOidcPatch, entraOidcVerifier = verifyEntraOidcPatch, adVerifier = verifyAdPatch, adRuntimeVerifier = verifyAdRuntime, adLoginBudgetVerifier = assertAdLoginBudget, admissionVerifier = verifyDeviceAdmissionPatch, admissionRegistryVerifier = admission.assertDeviceAdmissionRegistry } = {}) {
  assertHubNodeVersion();
  if (Object.keys(env).some(name => /^meshcentral_/i.test(name))) fail('ENV_OVERRIDE_DENIED', 'MeshCentral environment overrides must be moved into the reviewed configuration before startup.');
  if (typeof configPath !== 'string' || !configPath.trim() || /[\0\r\n]/.test(configPath)) fail('CONFIG_REQUIRED', 'Specify --config or ABIT_MESH_CONFIG with the private config.json path.');
  const filename = path.resolve(configPath), dataPath = path.dirname(filename);
  if (path.basename(filename) !== 'config.json') fail('CONFIG_INVALID', 'Use config.json in the explicit private Mesh datapath.');
  assertNoLinks(filename);
  if (!fs.existsSync(filename) || !fs.lstatSync(filename).isFile() || fs.statSync(filename).size > 1048576) fail('CONFIG_INVALID', 'The explicit private Mesh config.json is missing or invalid.');
  privacyCheck(dataPath);
  let config; try { config = JSON.parse(fs.readFileSync(filename, 'utf8')); } catch { fail('CONFIG_INVALID', 'Private Mesh configuration is invalid JSON.'); }
  const details = validateMeshConfiguration(config, dataPath);
  if (details.adAuth && platform !== 'linux') fail('AD_PLATFORM_REQUIRED', 'The reviewed online Kerberos AD adapter requires the Linux gateway.');
  const dependencies = inspectMeshDependencies({ root, platform, env, lookup, googleOidc: details.googleOidc, entraOidc: details.entraOidc });
  if (!fs.existsSync(dependencies.meshEntry)) fail('DEPENDENCY_MISSING', 'The pinned MeshCentral entry point is unavailable.');
  verifyRdpTrustIfMarked(dataPath,path.dirname(dependencies.meshEntry));
  const securityPatch = await verifyMeshEntry(dependencies.meshEntry, securityVerifier);
  const adPatch = details.adAuth ? await verifyAdEntry(dependencies.meshEntry, adVerifier) : undefined;
  const adRuntime = details.adAuth ? await verifyAdRuntimeEntry(adRuntimeVerifier) : undefined;
  const adLoginBudget = details.adAuth ? await verifyAdLoginBudgetEntry(details.adLoginAttemptDatabase, adLoginBudgetVerifier) : undefined;
  const oidcPatch = details.adAuth ? undefined : details.entraOidc ? await verifyEntraOidcEntry(dependencies.meshEntry, entraOidcVerifier) : details.googleOidc ? await verifyGoogleOidcEntry(dependencies.meshEntry, oidcVerifier) : undefined;
  const admissionPatch = details.deviceAdmissionDatabase ? await verifyDeviceAdmissionEntry(dependencies.meshEntry, details.deviceAdmissionDatabase, admissionVerifier, admissionRegistryVerifier) : undefined;
  return { configPath: filename, dataPath, ...details, ...dependencies, securityPatch, ...(oidcPatch ? { oidcPatch } : {}), ...(adPatch ? { adPatch, adRuntime, adLoginBudget } : {}), ...(admissionPatch ? { admissionPatch } : {}) };
}
export async function launchMesh(plan, { spawnImpl = spawn, parent = process, platform = process.platform, stopTimeoutMs = 20000, securityVerifier = verifySecurityPatch, oidcVerifier = verifyOidcPatch, entraOidcVerifier = verifyEntraOidcPatch, adVerifier = verifyAdPatch, adRuntimeVerifier = verifyAdRuntime, adLoginBudgetVerifier = assertAdLoginBudget, admissionVerifier = verifyDeviceAdmissionPatch, admissionRegistryVerifier = admission.assertDeviceAdmissionRegistry } = {}) {
  assertHubNodeVersion();
  // Re-read the approved entry immediately before spawning, even when a caller retained an older preflight plan.
  verifyRdpTrustIfMarked(plan.dataPath,path.dirname(plan.meshEntry));
  await verifyMeshEntry(plan.meshEntry, securityVerifier);
  if (plan.adAuth) { await verifyAdEntry(plan.meshEntry, adVerifier); await verifyAdRuntimeEntry(adRuntimeVerifier); await verifyAdLoginBudgetEntry(plan.adLoginAttemptDatabase, adLoginBudgetVerifier); }
  else if (plan.entraOidc) await verifyEntraOidcEntry(plan.meshEntry, entraOidcVerifier);
  else if (plan.googleOidc) await verifyGoogleOidcEntry(plan.meshEntry, oidcVerifier);
  if (plan.deviceAdmissionDatabase) await verifyDeviceAdmissionEntry(plan.meshEntry, plan.deviceAdmissionDatabase, admissionVerifier, admissionRegistryVerifier);
  const entry = plan.adAuth && plan.deviceAdmissionDatabase && plan.publicUrl === 'https://mcp.abit.ai'
    ? path.join(repository, 'src', 'abit-company-inventory.cjs') : plan.meshEntry;
  const args = ['--disable-proto=delete', entry, '--datapath', plan.dataPath, '--launch', String(parent.pid)];
  return new Promise((resolve, reject) => {
    let child;
    try { child = spawnImpl(process.execPath, args, { cwd: plan.dataPath, stdio: ['pipe', 'inherit', 'inherit'], windowsHide: true }); }
    catch { reject(new MeshStartError('SPAWN_FAILED', 'MeshCentral could not be started.')); return; }
    child.stdin?.on?.('error', () => {});
    let settled = false, timer, stopping = false;
    const cleanup = () => {
      clearTimeout(timer);
      parent.removeListener('SIGINT', interrupt); parent.removeListener('SIGTERM', terminate); parent.removeListener('exit', exit);
    };
    const finish = (code, signal) => {
      if (settled) return; settled = true; cleanup();
      resolve(Number.isInteger(code) ? code : signal ? 128 + (os.constants.signals[signal] || 1) : 1);
    };
    const stop = () => {
      if (settled || stopping) return; stopping = true;
      // Upstream handles SIGINT with Stop(); on Windows its parent-pipe EOF is the supported launch-parent shutdown path.
      if (platform === 'win32') child.stdin?.end();
      else child.kill('SIGINT');
      timer = setTimeout(() => { if (!settled) child.kill('SIGKILL'); }, stopTimeoutMs); timer.unref?.();
    };
    const interrupt = () => stop(), terminate = () => stop();
    const exit = () => { if (!settled) { child.stdin?.end(); child.kill('SIGTERM'); } };
    parent.on('SIGINT', interrupt); parent.on('SIGTERM', terminate); parent.on('exit', exit);
    child.once('error', () => { if (!settled) { settled = true; cleanup(); reject(new MeshStartError('SPAWN_FAILED', 'MeshCentral child process failed.')); } });
    child.once('close', finish);
  });
}
function argumentsFor(argv, env) {
  const result = { configPath: env.ABIT_MESH_CONFIG };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--check') result.check = true;
    else if (argv[i] === '--help' || argv[i] === '-h') result.help = true;
    else if (argv[i] === '--config' && argv[i + 1] && !argv[i + 1].startsWith('--')) result.configPath = argv[++i];
    else fail('INVALID_ARGUMENT', 'Use --config PATH, --check or --help; upstream service-install flags are not accepted.');
  }
  return result;
}
if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    assertHubNodeVersion();
    const args = argumentsFor(process.argv.slice(2), process.env);
    if (args.help) console.log('Usage: npm run start:mesh -- --config /absolute/private/config.json [--check]\nABIT_MESH_CONFIG may supply the path. --check is read-only. Startup does not install packages or create an OS service.');
    else {
      const plan = await preflightMesh(args);
      if (args.check) console.log(JSON.stringify({ valid: true, activation: 'not-performed', meshVersion: plan.meshVersion, checkedDependencyCount: plan.checkedDependencyCount, securityPatch: plan.securityPatch.patchId, meshPort: plan.meshPort, agentPort: plan.agentPort }));
      else process.exitCode = await launchMesh(plan);
    }
  } catch (error) {
    console.error(JSON.stringify({ error: { code: (error instanceof MeshStartError || error instanceof MeshSecurityPatchError) ? error.code : 'PREFLIGHT_FAILED', message: (error instanceof MeshStartError || error instanceof MeshSecurityPatchError) ? error.message : 'Mesh startup preflight failed; inspect private configuration and installed dependencies.' } }));
    process.exitCode = 1;
  }
}
