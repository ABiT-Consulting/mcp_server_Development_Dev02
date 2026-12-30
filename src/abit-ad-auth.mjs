import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createConnection } from 'node:net';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { reserveAdLoginAttempt } from './abit-ad-login-budget.mjs';

const BINARIES = Object.freeze({
  kinit: '/usr/bin/kinit.mit',
  kdestroy: '/usr/bin/kdestroy.mit',
  ldapsearch: '/usr/bin/ldapsearch',
  ldapwhoami: '/usr/bin/ldapwhoami',
});
const DNS = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const ACCOUNT = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
const UINT32 = /^(?:0|[1-9][0-9]{0,9})$/;
const MAX_OUTPUT = 256 * 1024;
const EPOCH_FILETIME = 116444736000000000n;

function failure() {
  const error = new Error('Active Directory sign-in failed.');
  error.code = 'AD_AUTH_FAILED';
  return error;
}
function invalidConfiguration() {
  const error = new Error('Active Directory configuration is invalid.');
  error.code = 'AD_CONFIGURATION_INVALID';
  return error;
}
function numberPart(value) {
  if (!UINT32.test(value) || BigInt(value) > 4294967295n) throw failure();
  return Number(value);
}
function validDomainSid(value) {
  if (typeof value !== 'string' || !/^S-1-5-21-(?:[0-9]+-){2}[0-9]+$/.test(value)) return false;
  try { return value.split('-').slice(4).every((part) => numberPart(part) > 0); } catch { return false; }
}
function isDomainChildSid(value, domainSid) {
  if (typeof value !== 'string' || !value.startsWith(domainSid + '-')) return false;
  try { return numberPart(value.slice(domainSid.length + 1)) > 0; } catch { return false; }
}

export function validateAdConfiguration(value) {
  try {
    const keys = ['realm', 'upnSuffix', 'dcHostname', 'searchBase', 'domainSid', 'netbiosDomain', 'requiredGroupSids'];
    if (!value || typeof value !== 'object' || Array.isArray(value) ||
        Object.keys(value).length !== keys.length || Object.keys(value).some((key) => !keys.includes(key))) throw failure();
    for (const key of keys.filter((key) => key !== 'requiredGroupSids')) {
      if (typeof value[key] !== 'string' || value[key] !== value[key].trim()) throw failure();
    }
    const realm = value.realm.toUpperCase();
    const upnSuffix = value.upnSuffix.toLowerCase();
    const dcHostname = value.dcHostname.toLowerCase();
    const netbiosDomain = value.netbiosDomain.toUpperCase();
    const searchBase = realm.toLowerCase().split('.').map((part) => 'DC=' + part).join(',');
    if (!DNS.test(realm.toLowerCase()) || !DNS.test(upnSuffix) || !DNS.test(dcHostname) ||
        !dcHostname.endsWith('.' + realm.toLowerCase()) ||
        value.searchBase.toLowerCase() !== searchBase.toLowerCase() ||
        !/^[A-Z0-9][A-Z0-9_-]{0,14}$/.test(netbiosDomain) || !validDomainSid(value.domainSid)) throw failure();
    if (!Array.isArray(value.requiredGroupSids) || value.requiredGroupSids.length < 1 || value.requiredGroupSids.length > 32 ||
        !value.requiredGroupSids.every((sid) => isDomainChildSid(sid, value.domainSid)) ||
        new Set(value.requiredGroupSids).size !== value.requiredGroupSids.length) throw failure();
    return Object.freeze({
      realm, upnSuffix, dcHostname, searchBase, domainSid: value.domainSid, netbiosDomain,
      requiredGroupSids: Object.freeze([...value.requiredGroupSids].sort()),
    });
  } catch { throw invalidConfiguration(); }
}

function parseUsername(value, configuration) {
  if (typeof value !== 'string' || value.length > 320 || value !== value.trim()) throw failure();
  const parts = value.toLowerCase().split('@');
  if ((parts.length !== 1 && parts.length !== 2) || !ACCOUNT.test(parts[0]) ||
      (parts.length === 2 && parts[1] !== configuration.upnSuffix)) throw failure();
  return parts.length === 2
    ? { upn: parts[0] + '@' + parts[1], principal: parts[0] + '@' + parts[1], enterprise: true }
    : { sam: parts[0], principal: parts[0] + '@' + configuration.realm, enterprise: false };
}

function escapeFilter(value) {
  return value.replace(/[\u0000()*\\]/g, (character) => '\\' + character.charCodeAt(0).toString(16).padStart(2, '0'));
}
function sidFromBytes(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 12 || bytes[0] !== 1 || bytes[1] < 1 || bytes[1] > 15 ||
      bytes.length !== 8 + bytes[1] * 4) throw failure();
  let authority = 0n;
  for (let index = 2; index < 8; index++) authority = (authority << 8n) | BigInt(bytes[index]);
  const components = ['S', '1', authority.toString()];
  for (let index = 0; index < bytes[1]; index++) components.push(String(bytes.readUInt32LE(8 + 4 * index)));
  return components.join('-');
}
function sidFilter(sid, domainSid) {
  if (!isDomainChildSid(sid, domainSid)) throw failure();
  const parts = sid.split('-');
  const bytes = Buffer.alloc(8 + (parts.length - 3) * 4);
  bytes[0] = 1; bytes[1] = parts.length - 3; bytes[7] = 5;
  parts.slice(3).forEach((part, index) => bytes.writeUInt32LE(numberPart(part), 8 + index * 4));
  return [...bytes].map((byte) => '\\' + byte.toString(16).padStart(2, '0')).join('');
}
function utf8(bytes) {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { throw failure(); }
}

// Parse only the small LDIF subset emitted by the fixed, attribute-scoped ldapsearch
// calls below. URL values, referrals, ranged/unknown attributes and malformed records
// are failures; none can turn into an additional network request or a partial identity.
function parseLdif(text, allowedAttributes) {
  if (typeof text !== 'string' || Buffer.byteLength(text) > MAX_OUTPUT || /\u0000|\r(?!\n)/.test(text)) throw failure();
  const lines = [];
  for (const line of text.replace(/\r\n/g, '\n').split('\n')) {
    if (line.startsWith(' ')) {
      if (!lines.length || !lines[lines.length - 1]) throw failure();
      lines[lines.length - 1] += line.slice(1);
    } else lines.push(line);
  }
  const entries = [];
  let entry = new Map();
  const finish = () => { if (entry.size) { entries.push(entry); entry = new Map(); } };
  for (const line of lines) {
    if (!line) { finish(); continue; }
    if (line.startsWith('#')) continue;
    const match = /^([a-z][a-z0-9-]*)(::?)(?: (.*))?$/i.exec(line);
    if (!match) throw failure();
    const name = match[1].toLowerCase();
    if (name !== 'dn' && !allowedAttributes.has(name)) throw failure();
    if (entry.size === 0 && name !== 'dn') throw failure();
    const raw = match[3] || '';
    let bytes;
    if (match[2] === '::') {
      if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(raw)) throw failure();
      bytes = Buffer.from(raw, 'base64');
      if (bytes.toString('base64') !== raw) throw failure();
    } else bytes = Buffer.from(raw, 'utf8');
    if (!entry.has(name)) entry.set(name, []);
    entry.get(name).push(bytes);
    if (entry.get(name).length > 2048) throw failure();
  }
  finish();
  if (entries.length !== 1) throw failure();
  return entries[0];
}
function single(entry, name, { optional = false } = {}) {
  const values = entry.get(name.toLowerCase());
  if (!values && optional) return undefined;
  if (!values || values.length !== 1) throw failure();
  return values[0];
}
function textValue(entry, name, options) { return utf8(single(entry, name, options)); }
function recordDn(entry, configuration) {
  const dn = textValue(entry, 'dn');
  if (!dn || dn.length > 4096 || /[\u0000-\u001f\u007f]/.test(dn) ||
      !dn.toLowerCase().endsWith(',' + configuration.searchBase.toLowerCase())) throw failure();
  return dn;
}
function accountState(entry, now) {
  const uac = numberPart(textValue(entry, 'userAccountControl'));
  const computed = numberPart(textValue(entry, 'msDS-User-Account-Control-Computed'));
  const expiresText = textValue(entry, 'accountExpires');
  if (!/^(?:0|[1-9][0-9]{0,18})$/.test(expiresText)) throw failure();
  const expires = BigInt(expiresText);
  if (!Number.isFinite(now) || now < 0 || expires > 9223372036854775807n) throw failure();
  const filetime = BigInt(Math.floor(now)) * 10000n + EPOCH_FILETIME;
  return {
    accountEnabled: !!(uac & 0x200) && !(uac & (0x2 | 0x800 | 0x1000 | 0x2000)),
    accountLocked: !!(computed & 0x10),
    accountExpired: expires !== 0n && expires !== 9223372036854775807n && expires <= filetime,
    passwordExpired: !!(computed & 0x800000),
  };
}
function accountAllowed(state) {
  return state.accountEnabled && !state.accountLocked && !state.accountExpired && !state.passwordExpired;
}
function accountFlags(entry, now) {
  if (!accountAllowed(accountState(entry, now))) throw failure();
}
function whoAmI(text, configuration) {
  if (typeof text !== 'string' || text.length > 512) throw failure();
  const value = text.replace(/\r?\n$/, '');
  if (isDomainChildSid(value.slice(2), configuration.domainSid) && value.startsWith('u:')) return { sid: value.slice(2) };
  const match = /^u:([^\\]+)\\([^\\]+)$/i.exec(value);
  if (!match || match[1].toUpperCase() !== configuration.netbiosDomain || !ACCOUNT.test(match[2])) throw failure();
  return { sam: match[2].toLowerCase() };
}
function userRecord(entry, configuration, requested, authenticated, now) {
  const dn = recordDn(entry, configuration);
  const sid = sidFromBytes(single(entry, 'objectSid'));
  const userPrincipalName = textValue(entry, 'userPrincipalName').toLowerCase();
  const samAccountName = textValue(entry, 'sAMAccountName').toLowerCase();
  const normalizedUpn = parseUsername(userPrincipalName, configuration);
  if (!normalizedUpn.upn || !ACCOUNT.test(samAccountName) || !isDomainChildSid(sid, configuration.domainSid) ||
      (authenticated.sid && authenticated.sid !== sid) ||
      (authenticated.sam && authenticated.sam !== samAccountName) ||
      (requested.upn && requested.upn !== userPrincipalName) ||
      (requested.sam && requested.sam !== samAccountName)) throw failure();
  accountFlags(entry, now);
  const displayBytes = single(entry, 'displayName', { optional: true });
  const displayName = displayBytes ? utf8(displayBytes) : userPrincipalName;
  if (!displayName || displayName.length > 256 || /[\u0000-\u001f\u007f]/.test(displayName)) throw failure();
  return { dn, sid, userPrincipalName, samAccountName, displayName };
}

export function createAdProcessRunner({ spawnProcess = spawn } = {}) {
  return async function runAdProcess({ command, args, input, env, cwd, timeoutMs, maxOutputBytes = MAX_OUTPUT }) {
    if (!Object.values(BINARIES).includes(command) || !Array.isArray(args) ||
        !Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60000 ||
        !Number.isInteger(maxOutputBytes) || maxOutputBytes < 1 || maxOutputBytes > MAX_OUTPUT) throw failure();
    return new Promise((resolve, reject) => {
      let child, timer, failed = false, settled = false, received = 0;
      const output = [];
      const finish = (error, result) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (error) reject(failure()); else resolve(result);
      };
      const stop = () => {
        failed = true;
        if (!child) return;
        try {
          if (process.platform !== 'win32' && Number.isInteger(child.pid)) process.kill(-child.pid, 'SIGKILL');
          else child.kill('SIGKILL');
        } catch { try { child.kill('SIGKILL'); } catch {} }
      };
      const receive = (chunk, keep) => {
        received += Buffer.byteLength(chunk);
        if (received > maxOutputBytes) { stop(); return; }
        if (keep && !failed) output.push(Buffer.from(chunk));
      };
      try {
        child = spawnProcess(command, args, {
          cwd, env, shell: false, detached: process.platform !== 'win32',
          windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'],
        });
        timer = setTimeout(stop, timeoutMs);
        child.once('error', () => finish(failure()));
        child.stdout.on('data', (chunk) => receive(chunk, true));
        child.stderr.on('data', (chunk) => receive(chunk, false));
        child.stdout.once('error', stop);
        child.stderr.once('error', stop);
        child.once('close', (code, signal) => {
          if (failed || code !== 0 || signal) { finish(failure()); return; }
          try { finish(null, { stdout: utf8(Buffer.concat(output)), exitCode: 0 }); } catch { finish(failure()); }
        });
        child.stdin.once('error', stop);
        child.stdin.end(input);
      } catch { stop(); finish(failure()); }
    });
  };
}

export const AD_VERIFIER = Object.freeze({
  helper: '/usr/local/libexec/abit-ad-verify-tgt',
  sha256: 'eb8b518d59b075e0657fbd3a9fc2cd247b124423f9dc527344ef1b0e87897790',
  socket: '/run/abit-ad-verifier.sock',
  statusSocket: '/run/abit-ad-status.sock',
  privateDirectory: '/run/abit-ad-verifier',
  callerUid: 722237112,
  maxCacheBytes: 65536,
});
export const AD_VERIFIER_FILES = Object.freeze([
  Object.freeze({"source":"scripts/abit-ad-verify-tgt.socket","path":"/etc/systemd/system/abit-ad-verify-tgt.socket","sha256":"0e0b3b569dd6fdbb74cd0dc7f95b91629a17c23375e48822f87f34bc5c3cc145"}),
  Object.freeze({"source":"scripts/abit-ad-verify-tgt@.service","path":"/etc/systemd/system/abit-ad-verify-tgt@.service","sha256":"dcfe5626c281535ddd2fc6fb70b592925d4cb0274db03a192769dd749ad3d469"}),
  Object.freeze({"source":"scripts/abit-ad-status.socket","path":"/etc/systemd/system/abit-ad-status.socket","sha256":"12bb29499d8f086cbd2c9b200e1d510e024f4c2a51086bf589e08a806a45c27e"}),
  Object.freeze({"source":"scripts/abit-ad-status@.service","path":"/etc/systemd/system/abit-ad-status@.service","sha256":"48f2d111aed9876e3cfea00afd519b10c4380d48af30fc8f75680ca0e6191e88"}),
  Object.freeze({"source":"scripts/abit-ad-verifier.tmpfiles","path":"/etc/tmpfiles.d/abit-ad-verifier.conf","sha256":"02e3ddcae62e76abf2b4cb6dedba391887492d0c9be9f079eb1c3a8f9c85b2a7"}),
]);

async function trustedParents(filename) {
  let current = path.dirname(filename);
  for (;;) {
    const info = await fs.lstat(current);
    if (!info.isDirectory() || info.isSymbolicLink() || info.uid !== 0 || (info.mode & 0o022)) throw failure();
    const parent = path.dirname(current);
    if (parent === current) return;
    current = parent;
  }
}
async function trustedRootFile(filename, executable) {
  await trustedParents(filename);
  const info = await fs.lstat(filename);
  if (!info.isFile() || info.isSymbolicLink() || info.uid !== 0 || (info.mode & 0o022) ||
      (executable && !(info.mode & 0o111)) || await fs.realpath(filename) !== filename) throw failure();
  return info;
}

export async function verifyAdRuntime() {
  try {
    if (process.platform !== 'linux' || process.getuid() !== AD_VERIFIER.callerUid) throw failure();
    for (const binary of Object.values(BINARIES)) await trustedRootFile(binary, true);
    const helper = await trustedRootFile(AD_VERIFIER.helper, true);
    if (helper.size < 1 || helper.size > 65536 ||
        createHash('sha256').update(await fs.readFile(AD_VERIFIER.helper)).digest('hex') !== AD_VERIFIER.sha256) throw failure();
    for (const file of AD_VERIFIER_FILES) {
      const info = await trustedRootFile(file.path, false);
      if (info.size < 1 || info.size > 65536 ||
          createHash('sha256').update(await fs.readFile(file.path)).digest('hex') !== file.sha256) throw failure();
    }
    for (const filename of [AD_VERIFIER.socket, AD_VERIFIER.statusSocket]) {
      await trustedParents(filename);
      const socket = await fs.lstat(filename);
      if (!socket.isSocket() || socket.isSymbolicLink() || socket.uid !== AD_VERIFIER.callerUid || socket.gid !== 0 ||
          (socket.mode & 0o777) !== 0o600) throw failure();
    }
    const privateDirectory = await fs.lstat(AD_VERIFIER.privateDirectory);
    if (!privateDirectory.isDirectory() || privateDirectory.isSymbolicLink() || privateDirectory.uid !== 0 ||
        (privateDirectory.mode & 0o777) !== 0o700) throw failure();
    const keytab = await trustedRootFile('/etc/krb5.keytab', false);
    if (keytab.mode & 0o077) throw failure();
    return Object.freeze({ ready: true, version: 1 });
  } catch { throw failure(); }
}

// Node's supported net API does not expose SO_PEERCRED. The client relies on the
// fixed socket beneath root-owned /run and the checked root-owned unit/helper.
// The privileged server independently enforces SO_PEERCRED for the caller UID.
export function createAdVerifierClient({ connect = createConnection } = {}) {
  return async function verifyCache({ packet, timeoutMs = 11000 }) {
    if (!Buffer.isBuffer(packet) || packet.length < 16 || packet.length > AD_VERIFIER.maxCacheBytes ||
        packet[0] !== 5 || packet[1] !== 4 || !Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 12000) throw failure();
    return new Promise((resolve, reject) => {
      let socket, timer, received = 0, accepted = false, settled = false;
      const finish = (success) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket?.destroy();
        if (success) resolve(true); else reject(failure());
      };
      try {
        socket = connect({ path: AD_VERIFIER.socket, allowHalfOpen: true });
        timer = setTimeout(() => finish(false), timeoutMs);
        socket.once('connect', () => socket.end(packet));
        socket.on('data', (data) => {
          received += data.length;
          if (received !== 1 || data.length !== 1 || (data[0] !== 0 && data[0] !== 1)) { finish(false); return; }
          accepted = data[0] === 1;
        });
        socket.once('end', () => finish(received === 1 && accepted));
        socket.once('error', () => finish(false));
        socket.once('close', () => finish(false));
      } catch { finish(false); }
    });
  };
}
const verifyCacheAtSocket = createAdVerifierClient();

function krbConfiguration(configuration) {
  return [
    '[libdefaults]', ' default_realm = ' + configuration.realm, ' dns_lookup_kdc = false',
    ' dns_lookup_realm = false', ' rdns = false', ' dns_canonicalize_hostname = false',
    ' forwardable = false', ' proxiable = false', ' ticket_lifetime = 10m',
    ' renew_lifetime = 0', ' udp_preference_limit = 1', '',
    '[realms]', ' ' + configuration.realm + ' = {',
    '  kdc = ' + configuration.dcHostname, '  kpasswd_server = ' + configuration.dcHostname, ' }', '',
    '[domain_realm]', ' .' + configuration.realm.toLowerCase() + ' = ' + configuration.realm,
    ' ' + configuration.realm.toLowerCase() + ' = ' + configuration.realm, '',
  ].join('\n');
}
function ldapArguments(configuration) {
  return [
    '-Q', '-N', '-Y', 'GSSAPI', '-O', 'minssf=128,maxssf=256,noanonymous,noplain',
    '-H', 'ldap://' + configuration.dcHostname + ':389', '-o', 'nettimeout=5',
  ];
}
const USER_ATTRIBUTES = Object.freeze([
  'objectSid', 'userPrincipalName', 'sAMAccountName', 'displayName',
  'userAccountControl', 'msDS-User-Account-Control-Computed', 'accountExpires',
]);
const GROUP_ATTRIBUTES = Object.freeze([
  'objectSid', 'tokenGroups', 'userAccountControl', 'msDS-User-Account-Control-Computed', 'accountExpires',
]);
const USER_ALLOWED = new Set(USER_ATTRIBUTES.map((value) => value.toLowerCase()));
const GROUP_ALLOWED = new Set(GROUP_ATTRIBUTES.map((value) => value.toLowerCase()));

// Dependency injection is for trusted tests only. Production imports authenticateAd,
// which uses these fixed binaries, the real bounded runner and the runtime checks.
export function createAdAuthenticator({
  runner = createAdProcessRunner(), runtimeCheck = verifyAdRuntime, verifyCache = verifyCacheAtSocket,
  resolvePrincipal = createAdPrincipalResolver(), reserveAttempt = reserveAdLoginAttempt,
  temporaryRoot = os.tmpdir(), now = Date.now, timeoutMs = 25000, maxConcurrent = 4,
} = {}) {
  if (typeof runner !== 'function' || typeof runtimeCheck !== 'function' || typeof verifyCache !== 'function' ||
      typeof resolvePrincipal !== 'function' || typeof reserveAttempt !== 'function' ||
      !Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60000 ||
      !Number.isInteger(maxConcurrent) || maxConcurrent < 1 || maxConcurrent > 16) throw invalidConfiguration();
  let active = 0;
  return async function authenticate({ username, password, configuration, databasePath }) {
    let directory, cacheName, environment, passwordInput, cachePacket, admitted = false;
    try {
      const checked = validateAdConfiguration(configuration);
      const requested = parseUsername(username, checked);
      if (!requested.upn) throw failure();
      if (typeof password !== 'string' || Buffer.byteLength(password) < 1 ||
          Buffer.byteLength(password) > 1024 || /[\u0000\r\n]/.test(password) || active >= maxConcurrent) throw failure();
      active++; admitted = true;
      const deadline = now() + timeoutMs;
      const runtime = await runtimeCheck();
      if (!runtime?.ready || runtime.version !== 1) throw failure();
      const principal = await resolvePrincipal({ userPrincipalName: requested.upn, configuration: checked });
      if (!principal || principal.userPrincipalName !== requested.upn ||
          !isDomainChildSid(principal.sid, checked.domainSid) || now() > deadline) throw failure();
      const reservation = reserveAttempt({ databasePath, sid: principal.sid });
      if (reservation?.reserved !== true) throw failure();
      directory = await fs.mkdtemp(path.join(temporaryRoot, 'abit-ad-'));
      await fs.chmod(directory, 0o700);
      const cacheFile = path.join(directory, 'credentials');
      const configFile = path.join(directory, 'krb5.conf');
      cacheName = 'FILE:' + cacheFile;
      await fs.writeFile(cacheFile, '', { mode: 0o600, flag: 'wx' });
      await fs.writeFile(configFile, krbConfiguration(checked), { mode: 0o600, flag: 'wx' });
      environment = {
        LANG: 'C', LC_ALL: 'C', KRB5_CONFIG: configFile, KRB5CCNAME: cacheName,
        KRB5_KTNAME: 'FILE:' + path.join(directory, 'absent.keytab'),
        KRB5_CLIENT_KTNAME: 'FILE:' + path.join(directory, 'absent-client.keytab'),
        LDAPNOINIT: '1', SSSD_KRB5_LOCATOR_DISABLE: 'true',
      };
      const step = async (command, args, { input, maxOutputBytes = MAX_OUTPUT } = {}) => {
        const remaining = Math.floor(deadline - now());
        if (remaining < 1) throw failure();
        const result = await runner({
          command, args, input, env: { ...environment }, cwd: directory,
          timeoutMs: Math.min(remaining, 60000), maxOutputBytes,
        });
        if (!result || result.exitCode !== 0 || typeof result.stdout !== 'string' ||
            Buffer.byteLength(result.stdout) > maxOutputBytes || now() > deadline) throw failure();
        return result.stdout;
      };
      passwordInput = Buffer.alloc(Buffer.byteLength(password) + 1);
      passwordInput.write(password, 0, 'utf8');
      passwordInput[passwordInput.length - 1] = 10;
      await step(BINARIES.kinit, [
        '-F', '-P', '-l', '10m', '-c', cacheName,
        ...(requested.enterprise ? ['-E'] : []), requested.principal,
      ], { input: passwordInput, maxOutputBytes: 8192 });
      passwordInput.fill(0);
      passwordInput = undefined;
      const cacheStat = await fs.lstat(cacheFile);
      if (!cacheStat.isFile() || cacheStat.isSymbolicLink() || cacheStat.size < 16 || cacheStat.size > AD_VERIFIER.maxCacheBytes ||
          (process.platform === 'linux' && ((cacheStat.mode & 0o077) || cacheStat.uid !== process.getuid()))) throw failure();
      if (deadline - now() < 12000) throw failure();
      cachePacket = await fs.readFile(cacheFile);
      if (cachePacket.length < 16 || cachePacket.length > AD_VERIFIER.maxCacheBytes ||
          cachePacket[0] !== 5 || cachePacket[1] !== 4 ||
          await verifyCache({ packet: cachePacket, timeoutMs: 11000 }) !== true ||
          now() > deadline) throw failure();
      cachePacket.fill(0);
      cachePacket = undefined;
      const authenticated = whoAmI(await step(BINARIES.ldapwhoami, ldapArguments(checked), { maxOutputBytes: 4096 }), checked);
      const selector = authenticated.sid
        ? '(objectSid=' + sidFilter(authenticated.sid, checked.domainSid) + ')'
        : '(sAMAccountName=' + escapeFilter(authenticated.sam) + ')';
      const first = parseLdif(await step(BINARIES.ldapsearch, [
        ...ldapArguments(checked), '-LLL', '-o', 'ldif-wrap=no', '-P', '3',
        '-a', 'never', '-l', '5', '-z', '2', '-b', checked.searchBase, '-s', 'sub',
        '(&(objectCategory=person)(objectClass=user)' + selector + ')', ...USER_ATTRIBUTES,
      ]), USER_ALLOWED);
      const user = userRecord(first, checked, requested, authenticated, now());
      if (user.sid !== principal.sid) throw failure();
      const second = parseLdif(await step(BINARIES.ldapsearch, [
        ...ldapArguments(checked), '-LLL', '-o', 'ldif-wrap=no', '-P', '3',
        '-a', 'never', '-l', '5', '-z', '1', '-b', user.dn, '-s', 'base',
        '(objectClass=user)', ...GROUP_ATTRIBUTES,
      ]), GROUP_ALLOWED);
      if (recordDn(second, checked).toLowerCase() !== user.dn.toLowerCase() ||
          sidFromBytes(single(second, 'objectSid')) !== user.sid) throw failure();
      accountFlags(second, now());
      const groupValues = second.get('tokengroups');
      if (!groupValues || groupValues.length < 1 || groupValues.length > 2048) throw failure();
      const groupSids = groupValues.map(sidFromBytes);
      if (new Set(groupSids).size !== groupSids.length || !checked.requiredGroupSids.every((sid) => groupSids.includes(sid))) throw failure();
      return Object.freeze({
        sid: user.sid, userPrincipalName: user.userPrincipalName, samAccountName: user.samAccountName,
        displayName: user.displayName, groupSids: Object.freeze(groupSids.sort()),
        accountEnabled: true, accountLocked: false, accountExpired: false, passwordExpired: false,
      });
    } catch { throw failure(); }
    finally {
      passwordInput?.fill(0);
      cachePacket?.fill(0);
      let cleanupFailed = false;
      if (directory) {
        if (environment && cacheName) {
          try {
            await runner({
              command: BINARIES.kdestroy, args: ['-q', '-c', cacheName], env: { ...environment },
              cwd: directory, timeoutMs: 1500, maxOutputBytes: 4096,
            });
          } catch {}
        }
        try { await fs.rm(directory, { recursive: true, force: true, maxRetries: 1 }); } catch { cleanupFailed = true; }
      }
      if (admitted) active--;
      if (cleanupFailed) throw failure();
    }
  };
}

export const authenticateAd = createAdAuthenticator();


const STATUS_ATTRIBUTES = new Set(['objectsid', 'useraccountcontrol', 'msds-user-account-control-computed', 'accountexpires']);
const MAX_STATUS_RESPONSE = 512 * 1024;

export function createAdStatusClient({ connect = createConnection } = {}) {
  return async function requestStatus({ sid, requiredGroupSids, userPrincipalName, timeoutMs = 11000 }) {
    const lookup = userPrincipalName !== undefined;
    if (lookup ? (typeof userPrincipalName !== 'string' || userPrincipalName.length > 320 || sid !== undefined || requiredGroupSids !== undefined)
      : (typeof sid !== 'string' || sid.length > 160 || !Array.isArray(requiredGroupSids) ||
        requiredGroupSids.length > 32 || requiredGroupSids.some((group) => typeof group !== 'string' || group.length > 160))) throw failure();
    const packet = Buffer.from(JSON.stringify(lookup ? { userPrincipalName } : { sid, requiredGroupSids }), 'utf8');
    if (packet.length > 4096 || !Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 12000) throw failure();
    return new Promise((resolve, reject) => {
      let socket, timer, settled = false, received = 0;
      const chunks = [];
      const finish = (response) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket?.destroy();
        if (response) resolve(response); else reject(failure());
      };
      try {
        socket = connect({ path: AD_VERIFIER.statusSocket, allowHalfOpen: true });
        timer = setTimeout(() => finish(null), timeoutMs);
        socket.once('connect', () => socket.end(packet));
        socket.on('data', (data) => {
          received += data.length;
          if (received > MAX_STATUS_RESPONSE) { finish(null); return; }
          chunks.push(Buffer.from(data));
        });
        socket.once('end', () => {
          try {
            const value = JSON.parse(utf8(Buffer.concat(chunks)));
            if (!value || typeof value !== 'object' || Array.isArray(value)) throw failure();
            finish(value);
          } catch { finish(null); }
        });
        socket.once('error', () => finish(null));
        socket.once('close', () => finish(null));
      } catch { finish(null); }
    });
  };
}

export function createAdStatusChecker({
  runtimeCheck = verifyAdRuntime, statusRequest = createAdStatusClient(), now = Date.now, maxConcurrent = 4,
} = {}) {
  if (typeof runtimeCheck !== 'function' || typeof statusRequest !== 'function' ||
      !Number.isInteger(maxConcurrent) || maxConcurrent < 1 || maxConcurrent > 16) throw invalidConfiguration();
  let active = 0;
  return async function check({ sid, configuration }) {
    let admitted = false;
    try {
      const checked = validateAdConfiguration(configuration);
      if (!isDomainChildSid(sid, checked.domainSid) || active >= maxConcurrent) throw failure();
      active++; admitted = true;
      const runtime = await runtimeCheck();
      if (!runtime?.ready || runtime.version !== 1) throw failure();
      const reply = await statusRequest({ sid, requiredGroupSids: [...checked.requiredGroupSids], timeoutMs: 11000 });
      if (!reply || reply.version !== 1 || typeof reply.found !== 'boolean') throw failure();
      const expected = reply.found ? ['version', 'found', 'accountLdif', 'groupsLdif'] : ['version', 'found'];
      if (Object.keys(reply).length !== expected.length || Object.keys(reply).some((key) => !expected.includes(key))) throw failure();
      if (!reply.found) return Object.freeze({ allowed: false });
      const account = parseLdif(reply.accountLdif, STATUS_ATTRIBUTES);
      const dn = recordDn(account, checked);
      if (sidFromBytes(single(account, 'objectSid')) !== sid) throw failure();
      if (!accountAllowed(accountState(account, now()))) return Object.freeze({ allowed: false });
      const groups = parseLdif(reply.groupsLdif, GROUP_ALLOWED);
      if (recordDn(groups, checked).toLowerCase() !== dn.toLowerCase() ||
          sidFromBytes(single(groups, 'objectSid')) !== sid) throw failure();
      if (!accountAllowed(accountState(groups, now()))) return Object.freeze({ allowed: false });
      const values = groups.get('tokengroups');
      if (!values || values.length < 1 || values.length > 2048) throw failure();
      const groupSids = values.map(sidFromBytes);
      if (new Set(groupSids).size !== groupSids.length) throw failure();
      return Object.freeze({ allowed: checked.requiredGroupSids.every((group) => groupSids.includes(group)) });
    } catch { throw failure(); }
    finally { if (admitted) active--; }
  };
}

export const checkAdAccountStatus = createAdStatusChecker();


const PRINCIPAL_ATTRIBUTES = new Set(['objectsid', 'userprincipalname']);

export function createAdPrincipalResolver({ statusRequest = createAdStatusClient() } = {}) {
  return async function resolve({ userPrincipalName, configuration }) {
    try {
      const checked = validateAdConfiguration(configuration);
      const requested = parseUsername(userPrincipalName, checked);
      if (!requested.upn) throw failure();
      const reply = await statusRequest({ userPrincipalName: requested.upn, timeoutMs: 11000 });
      const keys = ['version', 'found', 'principalLdif'];
      if (!reply || reply.version !== 1 || reply.found !== true ||
          Object.keys(reply).length !== keys.length || Object.keys(reply).some((key) => !keys.includes(key))) throw failure();
      const entry = parseLdif(reply.principalLdif, PRINCIPAL_ATTRIBUTES);
      recordDn(entry, checked);
      const sid = sidFromBytes(single(entry, 'objectSid'));
      const upn = textValue(entry, 'userPrincipalName').toLowerCase();
      if (!isDomainChildSid(sid, checked.domainSid) || upn !== requested.upn) throw failure();
      return Object.freeze({ sid, userPrincipalName: upn });
    } catch { throw failure(); }
  };
}
